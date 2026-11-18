/*
 * Persistent, user-only Linux perf counters, one four-event group per fixed TID.
 * Compile (Linux):
 *   cc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared pmu_counter.c -o pmu_counter.so
 * Self-check (Linux, subject to the host's normal perf permissions):
 *   python3 pmu_counter.py --library ./pmu_counter.so --self-test
 *
 * Public ABI below is mirrored by pmu_counter.py. Calls must be serialized by
 * one collector. init opens all groups, then enables them; they remain counting
 * until close. snapshot never enables, disables, resets, or scales counters.
 * A snapshot across TIDs is sequential, NOT an atomic task-wide snapshot.
 * Each row brackets its own read with CLOCK_MONOTONIC. Take differences of
 * cumulative values in the controller, and retain enabled/running time deltas.
 *
 * Thread identity is checked before and after opening each group. A snapshot
 * checks existence in that same TGID using tgkill(..., 0), which sends no signal.
 * It cannot prove absence of a TID exit/reuse between checks; the controller
 * must retain /proc starttime/lifecycle checks and reject changed identities.
 * No privilege escalation or system configuration is performed.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/perf_event.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define PMU_COUNTER_ABI_VERSION 1u
#define PMU_COUNTER_EVENTS 4u
#define PMU_COUNTER_MAX_TIDS 4096u

enum pmu_counter_event_index {
    PMU_INSTRUCTIONS = 0, PMU_CYCLES = 1,
    PMU_BRANCHES = 2, PMU_BRANCH_MISSES = 3
};
enum pmu_counter_record_flags {
    PMU_RECORD_GROUP_READ_OK = 1u << 0,
    PMU_RECORD_THREAD_EXISTS_BEFORE = 1u << 1,
    PMU_RECORD_THREAD_EXISTS_AFTER = 1u << 2,
    PMU_RECORD_VALID = 1u << 3
};

/* Exactly 128 bytes on the intended Linux x86-64 ABI. uint64 values stay raw. */
struct pmu_counter_record {
    uint32_t abi_version;
    int32_t tid;
    int32_t tgid;
    int32_t error_no;
    uint64_t starttime_ticks;
    uint64_t mono_before_ns;
    uint64_t mono_after_ns;
    uint64_t time_enabled_ns;
    uint64_t time_running_ns;
    uint64_t value[PMU_COUNTER_EVENTS];
    uint64_t event_id[PMU_COUNTER_EVENTS];
    uint32_t flags;
    uint32_t reserved;
};
_Static_assert(sizeof(struct pmu_counter_record) == 128, "Unsupported record ABI");

struct thread_group {
    pid_t tid;
    pid_t tgid;
    uint64_t starttime;
    int fd[PMU_COUNTER_EVENTS];
    uint64_t ids[PMU_COUNTER_EVENTS];
};
struct read_group {
    uint64_t nr;
    uint64_t time_enabled;
    uint64_t time_running;
    struct { uint64_t value; uint64_t id; } values[PMU_COUNTER_EVENTS];
};
_Static_assert(sizeof(struct read_group) == 88, "Unexpected perf group-read size");

static struct thread_group *groups;
static size_t group_count;
static char error_text[512];
static const uint64_t configs[PMU_COUNTER_EVENTS] = {0x1,0x0,0x8d1,0x20d1};
static const char *const event_names[PMU_COUNTER_EVENTS] = {"instructions","cycles","load_l1_miss","load_l3_miss"};

static int fail(int error, const char *format, ...) {
    va_list args;
    va_start(args, format);
    vsnprintf(error_text, sizeof(error_text), format, args);
    va_end(args);
    errno = error ? error : EIO;
    return -1;
}

static int monotonic_ns(uint64_t *out) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    *out = (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
    return 0;
}

static int thread_exists(pid_t tgid, pid_t tid) {
    return (int)syscall(SYS_tgkill, tgid, tid, 0);
}

/* /proc/<tid>/stat field 22, with comm allowed to contain spaces and ')'. */
static int read_identity(pid_t tid, pid_t *tgid, uint64_t *starttime) {
    char path[64], buffer[8192];
    snprintf(path, sizeof(path), "/proc/%d/stat", (int)tid);
    FILE *file = fopen(path, "re");
    if (!file) return -1;
    if (!fgets(buffer, sizeof(buffer), file)) {
        int error = ferror(file) ? errno : ESRCH;
        fclose(file); errno = error ? error : EIO; return -1;
    }
    fclose(file);
    char *end_comm = strrchr(buffer, ')');
    if (!end_comm || end_comm[1] != ' ') { errno = EPROTO; return -1; }
    char *save = NULL;
    char *token = strtok_r(end_comm + 2, " \t\n", &save);
    for (unsigned field = 3; field < 22 && token; ++field)
        token = strtok_r(NULL, " \t\n", &save);
    if (!token) { errno = EPROTO; return -1; }
    char *tail = NULL;
    errno = 0;
    unsigned long long ticks = strtoull(token, &tail, 10);
    if (errno || !tail || *tail != '\0' || token[0] == '-') {
        errno = EPROTO; return -1;
    }
    *starttime = (uint64_t)ticks;
    snprintf(path, sizeof(path), "/proc/%d/status", (int)tid);
    file = fopen(path, "re");
    if (!file) return -1;
    int found = 0;
    while (fgets(buffer, sizeof(buffer), file)) {
        int parsed = 0;
        if (sscanf(buffer, "Tgid: %d", &parsed) == 1 && parsed > 0) {
            *tgid = (pid_t)parsed; found = 1; break;
        }
    }
    int error = ferror(file) ? errno : 0;
    fclose(file);
    if (!found) { errno = error ? error : ESRCH; return -1; }
    return 0;
}

/* Always release all owned descriptors, even if disabling a departed task fails. */
static int release_groups(void) {
    int first_error = 0;
    for (size_t i = 0; i < group_count; ++i) {
        if (groups[i].fd[0] >= 0 &&
            ioctl(groups[i].fd[0], PERF_EVENT_IOC_DISABLE, PERF_IOC_FLAG_GROUP) < 0)
            if (!first_error) first_error = errno;
        /* Close children first; the whole group is already disabled. */
        for (size_t j = PMU_COUNTER_EVENTS; j > 0; --j) {
            int fd = groups[i].fd[j - 1];
            if (fd >= 0 && close(fd) < 0 && !first_error) first_error = errno;
            groups[i].fd[j - 1] = -1;
        }
    }
    free(groups); groups = NULL; group_count = 0;
    return first_error;
}

unsigned pmu_counter_abi_version(void) { return PMU_COUNTER_ABI_VERSION; }
size_t pmu_counter_record_size(void) { return sizeof(struct pmu_counter_record); }
size_t pmu_counter_count(void) { return group_count; }
const char *pmu_counter_last_error(void) { return error_text; }

/* 0 success; -1 with errno/message. Re-init of an active context is rejected. */
int pmu_counter_init(const char *comma_separated_tids) {
    if (groups) return fail(EBUSY, "A counter context is already active");
    if (!comma_separated_tids || !*comma_separated_tids)
        return fail(EINVAL, "TID list is empty");
    pid_t tids[PMU_COUNTER_MAX_TIDS];
    size_t count = 0;
    const char *p = comma_separated_tids;
    for (;;) {
        while (*p == ' ' || *p == '\t') ++p;
        if (*p < '0' || *p > '9') return fail(EINVAL, "Expected a positive decimal TID");
        char *tail = NULL;
        errno = 0;
        long value = strtol(p, &tail, 10);
        if (errno || value <= 0 || value > INT_MAX)
            return fail(EINVAL, "TID is outside positive pid_t range");
        if (count == PMU_COUNTER_MAX_TIDS)
            return fail(E2BIG, "Too many TIDs (maximum %u)", PMU_COUNTER_MAX_TIDS);
        for (size_t i = 0; i < count; ++i)
            if (tids[i] == (pid_t)value) return fail(EINVAL, "Duplicate TID %ld", value);
        tids[count++] = (pid_t)value;
        p = tail;
        while (*p == ' ' || *p == '\t') ++p;
        if (!*p) break;
        if (*p != ',') return fail(EINVAL, "Expected comma after TID %ld", value);
        ++p;
    }
    groups = calloc(count, sizeof(*groups));
    if (!groups) return fail(ENOMEM, "Cannot allocate counter context");
    group_count = count;
    for (size_t i = 0; i < count; ++i)
        for (size_t j = 0; j < PMU_COUNTER_EVENTS; ++j) groups[i].fd[j] = -1;
    for (size_t i = 0; i < count; ++i) {
        struct thread_group *g = &groups[i];
        g->tid = tids[i];
        if (read_identity(g->tid, &g->tgid, &g->starttime) < 0) {
            int error = errno;
            fail(error, "Cannot establish identity for TID %d: %s", (int)g->tid, strerror(error));
            release_groups(); errno = error; return -1;
        }
        for (size_t j = 0; j < PMU_COUNTER_EVENTS; ++j) {
            struct perf_event_attr attr;
            memset(&attr, 0, sizeof(attr));
            attr.size = sizeof(attr);
            attr.type = (j < 2) ? PERF_TYPE_HARDWARE : PERF_TYPE_RAW;
            attr.config = configs[j];
            attr.disabled = (j == 0);
            attr.exclude_kernel = 1;
            attr.exclude_hv = 1;
            attr.inherit = 0;
            attr.read_format = PERF_FORMAT_GROUP | PERF_FORMAT_ID |
                PERF_FORMAT_TOTAL_TIME_ENABLED | PERF_FORMAT_TOTAL_TIME_RUNNING;
            int leader = (j == 0) ? -1 : g->fd[0];
            g->fd[j] = (int)syscall(SYS_perf_event_open, &attr, g->tid, -1,
                                    leader, PERF_FLAG_FD_CLOEXEC);
            if (g->fd[j] < 0 || ioctl(g->fd[j], PERF_EVENT_IOC_ID, &g->ids[j]) < 0) {
                int error = errno;
                fail(error, "Cannot open/read ID for TID %d %s: %s", (int)g->tid, event_names[j], strerror(error));
                release_groups(); errno = error; return -1;
            }
        }
        pid_t after_tgid = 0; uint64_t after_start = 0;
        int identity_rc = read_identity(g->tid, &after_tgid, &after_start);
        if (identity_rc < 0 || after_tgid != g->tgid || after_start != g->starttime) {
            int error = identity_rc < 0 ? errno : ESTALE;
            fail(error, "TID %d disappeared/changed while opening counters", (int)g->tid);
            release_groups(); errno = error; return -1;
        }
    }
    for (size_t i = 0; i < count; ++i) {
        if (ioctl(groups[i].fd[0], PERF_EVENT_IOC_RESET, PERF_IOC_FLAG_GROUP) < 0 ||
            ioctl(groups[i].fd[0], PERF_EVENT_IOC_ENABLE, PERF_IOC_FLAG_GROUP) < 0) {
            int error = errno;
            fail(error, "Cannot enable counter group for TID %d: %s", (int)groups[i].tid, strerror(error));
            release_groups(); errno = error; return -1;
        }
    }
    error_text[0] = '\0';
    return 0;
}

/*
 * Returns configured row count on success, -1 if ANY row fails. On row failure,
 * all configured rows are still populated; inspect error_no/flags, reject the
 * failed snapshot for strict collective labels. maxn<count is rejected before
 * reading any group. A short or zero-byte read never becomes zero counters.
 */
int pmu_counter_snapshot(struct pmu_counter_record *buffer, size_t maxn) {
    if (!groups) return fail(ENODEV, "Counter context is not initialized");
    if (!buffer) return fail(EFAULT, "Snapshot buffer is null");
    if (maxn < group_count) return fail(ENOSPC, "Snapshot buffer holds %zu rows; need %zu", maxn, group_count);
    memset(buffer, 0, group_count * sizeof(*buffer));
    int first_error = 0; pid_t first_tid = 0; size_t failed = 0;
    for (size_t i = 0; i < group_count; ++i) {
        struct thread_group *g = &groups[i];
        struct pmu_counter_record *r = &buffer[i];
        r->abi_version = PMU_COUNTER_ABI_VERSION;
        r->tid = g->tid; r->tgid = g->tgid; r->starttime_ticks = g->starttime;
        memcpy(r->event_id, g->ids, sizeof(g->ids));
        if (thread_exists(g->tgid, g->tid) < 0) { r->error_no = errno; goto row_done; }
        r->flags |= PMU_RECORD_THREAD_EXISTS_BEFORE;
        if (monotonic_ns(&r->mono_before_ns) < 0) { r->error_no = errno; goto row_done; }
        struct read_group raw;
        ssize_t bytes;
        do { bytes = read(g->fd[0], &raw, sizeof(raw)); } while (bytes < 0 && errno == EINTR);
        int read_error = bytes < 0 ? errno : 0;
        if (monotonic_ns(&r->mono_after_ns) < 0) { r->error_no = errno; goto row_done; }
        if (bytes != (ssize_t)sizeof(raw)) {
            r->error_no = read_error ? read_error : EIO; goto row_done;
        }
        if (raw.nr != PMU_COUNTER_EVENTS || raw.time_running > raw.time_enabled) {
            r->error_no = EPROTO; goto row_done;
        }
        r->time_enabled_ns = raw.time_enabled;
        r->time_running_ns = raw.time_running;
        unsigned seen = 0;
        for (size_t j = 0; j < PMU_COUNTER_EVENTS; ++j) {
            size_t k;
            for (k = 0; k < PMU_COUNTER_EVENTS; ++k) if (g->ids[k] == raw.values[j].id) break;
            if (k == PMU_COUNTER_EVENTS || (seen & (1u << k))) {
                r->error_no = EPROTO; goto row_done;
            }
            seen |= 1u << k;
            r->value[k] = raw.values[j].value;
        }
        if (seen != (1u << PMU_COUNTER_EVENTS) - 1u) { r->error_no = EPROTO; goto row_done; }
        r->flags |= PMU_RECORD_GROUP_READ_OK;
        if (thread_exists(g->tgid, g->tid) < 0) { r->error_no = errno; goto row_done; }
        r->flags |= PMU_RECORD_THREAD_EXISTS_AFTER | PMU_RECORD_VALID;
row_done:
        if (r->error_no) {
            if (!first_error) { first_error = r->error_no; first_tid = g->tid; }
            ++failed;
        }
    }
    if (failed) return fail(first_error, "%zu/%zu TID reads failed; first TID %d: %s",
                            failed, group_count, (int)first_tid, strerror(first_error));
    error_text[0] = '\0';
    return (int)group_count;
}

/* Idempotent cleanup; descriptors are closed even if a disable reports error. */
int pmu_counter_close(void) {
    int error = release_groups();
    if (error) return fail(error, "Counter cleanup completed with an ioctl/close error: %s", strerror(error));
    error_text[0] = '\0';
    return 0;
}
