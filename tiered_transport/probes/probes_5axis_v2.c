#define _GNU_SOURCE
#include <immintrin.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>

static uint32_t rand32(uint32_t *s) {
    uint32_t x = *s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return *s = x;
}

static uint64_t thread_cpu_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t)) exit(1);
    return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec;
}

static uint64_t mono_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) exit(1);
    return (uint64_t)t.tv_sec * 1000000000ull + t.tv_nsec;
}

static void pin_cpu(int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        perror("sched_setaffinity");
        exit(1);
    }
}

/* ==================== AXIS 1: Data Memory Cliff + MLP + Bandwidth ==================== */
static uint32_t *make_cycle(unsigned kib, uint32_t seed) {
    unsigned lines = kib * 16u;
    uint32_t *next = NULL;
    uint32_t *order = (uint32_t *)malloc((size_t)lines * sizeof(*order));
    if (!order || posix_memalign((void **)&next, 4096, (size_t)kib * 1024u)) exit(1);
    memset(next, 0, (size_t)kib * 1024u);
    for (unsigned i = 0; i < lines; ++i) order[i] = i * 16u;
    for (unsigned i = lines - 1; i; --i) {
        unsigned j = rand32(&seed) % (i + 1);
        uint32_t t = order[i]; order[i] = order[j]; order[j] = t;
    }
    for (unsigned i = 0; i < lines; ++i) next[order[i]] = order[(i + 1) % lines];
    free(order);
    return next;
}

__attribute__((noinline))
static uint32_t chase1(const uint32_t *next, uint32_t at, uint64_t steps) {
    for (uint64_t i = 0; i < steps; ++i) at = next[at];
    return at;
}

/* Four disjoint dependency cycles sharing the SAME total footprint as chase1.
 * Four adjacent starts in one cycle revisit three preceding-stream lines per
 * iteration; they are not an independent four-chain calibration workload.
 */
static uint32_t *make_cycle4(unsigned kib, uint32_t seed, uint32_t starts[4]) {
    const unsigned lines = kib * 16u;
    if (!kib || lines % 4u) exit(1);
    const unsigned per_lane = lines / 4u;
    uint32_t *next = NULL;
    uint32_t *order = malloc((size_t)per_lane * sizeof(*order));
    if (!order || posix_memalign((void **)&next, 4096, (size_t)kib * 1024u)) exit(1);
    memset(next, 0, (size_t)kib * 1024u);
    for (unsigned lane = 0; lane < 4u; ++lane) {
        const unsigned base = lane * per_lane;
        for (unsigned i = 0; i < per_lane; ++i) order[i] = (base + i) * 16u;
        for (unsigned i = per_lane - 1u; i; --i) {
            unsigned j = rand32(&seed) % (i + 1u);
            uint32_t tmp = order[i]; order[i] = order[j]; order[j] = tmp;
        }
        for (unsigned i = 0; i < per_lane; ++i)
            next[order[i]] = order[(i + 1u) % per_lane];
        starts[lane] = order[0];
    }
    free(order);
    return next;
}

__attribute__((noinline))
static uint32_t chase4(const uint32_t *next, uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint64_t steps) {
    for (uint64_t i = 0; i < steps; ++i) {
        a = next[a]; b = next[b]; c = next[c]; d = next[d];
    }
    return a ^ b ^ c ^ d;
}


static uint32_t *make_cycle_k(unsigned kib, unsigned k, uint32_t seed, uint32_t starts[8]) {
    const unsigned lines = kib * 16u;
    if (!kib || k == 0u || k > 8u || lines % k) exit(1);
    const unsigned per_lane = lines / k;
    uint32_t *next = NULL;
    uint32_t *order = (uint32_t *)malloc((size_t)per_lane * sizeof(*order));
    if (!order || posix_memalign((void **)&next, 4096, (size_t)kib * 1024u)) exit(1);
    memset(next, 0, (size_t)kib * 1024u);
    for (unsigned lane = 0; lane < k; ++lane) {
        const unsigned base = lane * per_lane;
        for (unsigned i = 0; i < per_lane; ++i) order[i] = (base + i) * 16u;
        for (unsigned i = per_lane - 1u; i; --i) {
            unsigned j = rand32(&seed) % (i + 1u);
            uint32_t tmp = order[i]; order[i] = order[j]; order[j] = tmp;
        }
        for (unsigned i = 0; i < per_lane; ++i)
            next[order[i]] = order[(i + 1u) % per_lane];
        starts[lane] = order[0];
    }
    free(order);
    return next;
}

__attribute__((noinline))
static uint32_t chase2(const uint32_t *next, uint32_t a, uint32_t b, uint64_t steps) {
    for (uint64_t i = 0; i < steps; ++i) { a = next[a]; b = next[b]; }
    return a ^ b;
}

__attribute__((noinline))
static uint32_t chase8(const uint32_t *next, uint32_t p[8], uint64_t steps) {
    uint32_t a=p[0], b=p[1], c=p[2], d=p[3], e=p[4], f=p[5], g=p[6], h=p[7];
    for (uint64_t i = 0; i < steps; ++i) {
        a = next[a]; b = next[b]; c = next[c]; d = next[d];
        e = next[e]; f = next[f]; g = next[g]; h = next[h];
    }
    p[0]=a; p[1]=b; p[2]=c; p[3]=d; p[4]=e; p[5]=f; p[6]=g; p[7]=h;
    return a^b^c^d^e^f^g^h;
}

static void ctl_send_v2(int cfd, int afd, const char *msg) {
    if (cfd < 0) return;
    if (write(cfd, msg, strlen(msg)) < 0) return;
    if (afd >= 0) { char buf[64]; ssize_t r = read(afd, buf, sizeof(buf)-1); (void)r; }
}

static void run_mem_joint_roi(int cpu, unsigned k, unsigned kib, uint64_t total_steps, const char *ctl, const char *ack) {
    pin_cpu(cpu);
    int cfd = (ctl && ctl[0]) ? open(ctl, O_WRONLY) : -1;
    int afd = (ack && ack[0]) ? open(ack, O_RDONLY) : -1;
    uint32_t starts[8] = {0};
    uint32_t *ring = make_cycle_k(kib, k, 314159u + kib * 17u + k * 131u, starts);
    uint64_t warm = (uint64_t)kib * 32ull;
    if (warm < 500000ull) warm = 500000ull;
    if (warm > 4000000ull) warm = 4000000ull;
    uint64_t w_it = warm / k;
    uint64_t iters = total_steps / k;
    volatile uint32_t sink = 0;
    if (k == 1) {
        uint32_t a = chase1(ring, starts[0], w_it);
        ctl_send_v2(cfd, afd, "enable\n");
        uint64_t s = thread_cpu_ns();
        a = chase1(ring, a, iters);
        uint64_t e = thread_cpu_ns();
        ctl_send_v2(cfd, afd, "disable\n");
        sink = a;
        printf("{\"k\":%u,\"kib\":%u,\"steps\":%llu,\"ns_per_load\":%.5f}\n", k, kib, (unsigned long long)(iters*k), (double)(e-s)/(double)(iters*k));
    } else if (k == 2) {
        sink ^= chase2(ring, starts[0], starts[1], w_it);
        ctl_send_v2(cfd, afd, "enable\n");
        uint64_t s = thread_cpu_ns();
        sink ^= chase2(ring, starts[0], starts[1], iters);
        uint64_t e = thread_cpu_ns();
        ctl_send_v2(cfd, afd, "disable\n");
        printf("{\"k\":%u,\"kib\":%u,\"steps\":%llu,\"ns_per_load\":%.5f}\n", k, kib, (unsigned long long)(iters*k), (double)(e-s)/(double)(iters*k));
    } else if (k == 4) {
        sink ^= chase4(ring, starts[0], starts[1], starts[2], starts[3], w_it);
        ctl_send_v2(cfd, afd, "enable\n");
        uint64_t s = thread_cpu_ns();
        sink ^= chase4(ring, starts[0], starts[1], starts[2], starts[3], iters);
        uint64_t e = thread_cpu_ns();
        ctl_send_v2(cfd, afd, "disable\n");
        printf("{\"k\":%u,\"kib\":%u,\"steps\":%llu,\"ns_per_load\":%.5f}\n", k, kib, (unsigned long long)(iters*k), (double)(e-s)/(double)(iters*k));
    } else if (k == 8) {
        uint32_t p[8]; memcpy(p, starts, sizeof(p));
        sink ^= chase8(ring, p, w_it);
        ctl_send_v2(cfd, afd, "enable\n");
        uint64_t s = thread_cpu_ns();
        sink ^= chase8(ring, p, iters);
        uint64_t e = thread_cpu_ns();
        ctl_send_v2(cfd, afd, "disable\n");
        printf("{\"k\":%u,\"kib\":%u,\"steps\":%llu,\"ns_per_load\":%.5f}\n", k, kib, (unsigned long long)(iters*k), (double)(e-s)/(double)(iters*k));
    }
    if (cfd >= 0) close(cfd);
    if (afd >= 0) close(afd);
    free(ring);
    if (sink == 42u) fprintf(stderr, "s\n");
}

static void run_axis1_mem(int cpu) {
    pin_cpu(cpu);
    const unsigned sizes[] = {
        16, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768,
        1024, 1280, 1536, 2048, 3072, 4096, 6144, 8192,
        12288, 16384, 24576, 32768, 49152, 65536, 131072, 196608, 262144
    };
    const int n = (int)(sizeof(sizes) / sizeof(sizes[0]));
    volatile uint32_t sink = 0;
    for (int i = 0; i < n; ++i) {
        unsigned kib = sizes[i];
        uint32_t *ring = make_cycle(kib, 314159u + i * 17u);
        uint32_t at = 0;
        uint64_t warm = (uint64_t)kib * 64ull;
        if (warm < 1000000ull) warm = 1000000ull;
        if (warm > 6000000ull) warm = 6000000ull;
        uint64_t steps = (kib <= 2048) ? 5000000ull : (kib <= 16384 ? 2500000ull : 1200000ull);
        at = chase1(ring, at, warm);
        for (int r = 0; r < 5; ++r) {
            uint64_t s = thread_cpu_ns();
            at = chase1(ring, at, steps);
            uint64_t e = thread_cpu_ns();
            printf("mem_mlp1,%u,%d,%.5f\n", kib, r, (double)(e - s) / (double)steps);
        }
        if (kib == 32 || kib == 256 || kib == 1536 || kib == 8192 || kib == 65536 || kib == 262144) {
            uint32_t st2[8] = {0};
            uint32_t *ring2 = make_cycle_k(kib, 2u, 314159u + i * 17u + 201u, st2);
            sink ^= chase2(ring2, st2[0], st2[1], warm / 2u);
            uint64_t s2 = steps / 2;
            for (int r = 0; r < 5; ++r) {
                uint64_t s = thread_cpu_ns();
                sink ^= chase2(ring2, st2[0], st2[1], s2);
                uint64_t e = thread_cpu_ns();
                printf("mem_mlp2,%u,%d,%.5f\n", kib, r, (double)(e - s) / (double)(s2 * 2ull));
            }
            free(ring2);

            uint32_t starts[4];
            uint32_t *ring4 = make_cycle4(kib, 314159u + i * 17u, starts);
            uint32_t a = starts[0], b = starts[1], c = starts[2], d = starts[3];
            sink ^= chase4(ring4, a, b, c, d, warm / 4u);
            uint64_t s4 = steps / 2;
            for (int r = 0; r < 5; ++r) {
                uint64_t s = thread_cpu_ns();
                uint32_t v = chase4(ring4, a, b, c, d, s4);
                uint64_t e = thread_cpu_ns();
                sink ^= v;
                printf("mem_mlp4,%u,%d,%.5f\n", kib, r, (double)(e - s) / (double)(s4 * 4ull));
            }
            free(ring4);

            uint32_t st8[8] = {0};
            uint32_t *ring8 = make_cycle_k(kib, 8u, 314159u + i * 17u + 809u, st8);
            uint32_t p8[8]; memcpy(p8, st8, sizeof(p8));
            sink ^= chase8(ring8, p8, warm / 8u);
            uint64_t s8 = steps / 4;
            for (int r = 0; r < 5; ++r) {
                uint64_t s = thread_cpu_ns();
                sink ^= chase8(ring8, p8, s8);
                uint64_t e = thread_cpu_ns();
                printf("mem_mlp8,%u,%d,%.5f\n", kib, r, (double)(e - s) / (double)(s8 * 8ull));
            }
            free(ring8);
        }
        sink ^= at;
        free(ring);
    }
    if (sink == 42) fprintf(stderr, "s\n");
}

/* 4-core STREAM triad bandwidth */
typedef struct {
    int cpu;
    double *a, *b, *c;
    size_t n;
    int iters;
    pthread_barrier_t *bar;
    double cpu_ms;
} stream_arg_t;

static void *stream_worker(void *arg) {
    stream_arg_t *p = (stream_arg_t *)arg;
    pin_cpu(p->cpu);
    double *a = p->a, *b = p->b, *c = p->c;
    size_t n = p->n;
    for (size_t i = 0; i < n; ++i) { a[i] = 1.0; b[i] = 2.0; c[i] = 3.0; }
    pthread_barrier_wait(p->bar);
    uint64_t t0 = thread_cpu_ns();
    for (int it = 0; it < p->iters; ++it) {
        double sc = 1.0001 + (double)it * 1e-6;
        for (size_t i = 0; i < n; ++i) a[i] = b[i] + sc * c[i];
    }
    uint64_t t1 = thread_cpu_ns();
    p->cpu_ms = (double)(t1 - t0) / 1e6;
    pthread_barrier_wait(p->bar);
    return NULL;
}

static void run_axis1_bw4(int cpus[4]) {
    /* 32 MiB per array per thread -> 3 * 32 = 96 MiB/thread, 384 MiB total -> guaranteed DRAM */
    size_t n = (32u * 1024u * 1024u) / sizeof(double);
    int iters = 12;
    pthread_t th[4];
    stream_arg_t args[4];
    pthread_barrier_t bar;
    pthread_barrier_init(&bar, NULL, 4);
    for (int k = 0; k < 4; ++k) {
        args[k].cpu = cpus[k];
        args[k].n = n;
        args[k].iters = iters;
        args[k].bar = &bar;
        if (posix_memalign((void **)&args[k].a, 64, n * sizeof(double)) ||
            posix_memalign((void **)&args[k].b, 64, n * sizeof(double)) ||
            posix_memalign((void **)&args[k].c, 64, n * sizeof(double))) exit(1);
    }
    uint64_t w0 = mono_ns();
    for (int k = 0; k < 4; ++k) pthread_create(&th[k], NULL, stream_worker, &args[k]);
    for (int k = 0; k < 4; ++k) pthread_join(th[k], NULL);
    uint64_t w1 = mono_ns();
    double total_bytes = 4.0 * (double)iters * (double)n * 3.0 * sizeof(double);
    double sum_cpu_s = (args[0].cpu_ms + args[1].cpu_ms + args[2].cpu_ms + args[3].cpu_ms) / 1000.0;
    double avg_wall_s = sum_cpu_s / 4.0;
    double gbps = total_bytes / (avg_wall_s * 1e9);
    printf("bw4_stream,0,0,%.5f,%.5f\n", gbps, (double)(w1 - w0) / 1e6);
    for (int k = 0; k < 4; ++k) { free(args[k].a); free(args[k].b); free(args[k].c); }
    pthread_barrier_destroy(&bar);
}

/* ==================== AXIS 2: Frontend / I-Cache / BTB Cliff Curve ==================== */
/* Mode 0 (fe_code): 1 JMP per 64B line (pure BTB/I-cache stress).
 * Mode 1 (fe_seq):  18 independent uops (10 ALU + 8 NOP, 36B) + 1 JMP rel32 per 64B line,
 *                   with jittered per-block entry/branch offsets (0..15B) to eliminate stride-64 BTB set aliasing.
 *                   At 4-32 KiB (L1i/DSB hit), directly measures true frontend/allocate width (6/5/4-wide);
 *                   at 48-4096 KiB, measures true L1i -> L2i/BTB -> L3i fetch-latency cliffs! */
static void run_axis2_frontend_impl(int cpu, int seq_body, const char *label) {
    pin_cpu(cpu);
    const unsigned sizes_kib[] = {4, 8, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 2048, 4096};
    const int ns = (int)(sizeof(sizes_kib) / sizeof(sizes_kib[0]));
    /* 10 independent 2B ALU ops (5 caller-saved regs x 2) + 8 2B NOPs = 18 uops (36B), critical path = 2 cycles */
    static const uint8_t body[36] = {
        0x01, 0xc0,  0x01, 0xc9,  0x01, 0xd2,  0x01, 0xf6,  0x01, 0xff,
        0x66, 0x90,  0x66, 0x90,  0x66, 0x90,  0x66, 0x90,
        0x01, 0xc0,  0x01, 0xc9,  0x01, 0xd2,  0x01, 0xf6,  0x01, 0xff,
        0x66, 0x90,  0x66, 0x90,  0x66, 0x90,  0x66, 0x90
    };
    for (int idx = 0; idx < ns; ++idx) {
        unsigned kib = sizes_kib[idx];
        unsigned blocks = kib * 16u; /* 64B per code block */
        size_t bytes = (size_t)blocks * 64u;
        uint8_t *code = (uint8_t *)mmap(NULL, bytes, PROT_READ | PROT_WRITE | PROT_EXEC,
                                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (code == MAP_FAILED) { perror("mmap"); exit(1); }
        memset(code, 0x90, bytes); /* NOP fill */
        unsigned *order = (unsigned *)malloc((size_t)blocks * sizeof(unsigned));
        uint32_t seed = 9876543u + idx * 31u;
        for (unsigned i = 0; i < blocks; ++i) order[i] = i;
        for (unsigned i = blocks - 1; i > 0; --i) {
            unsigned j = rand32(&seed) % (i + 1);
            unsigned t = order[i]; order[i] = order[j]; order[j] = t;
        }
        for (unsigned i = 0; i < blocks; ++i) {
            unsigned cur = order[i];
            size_t jit_cur = seq_body ? ((size_t)((cur * 13u) & 15u)) : 0u;
            size_t jmp_off = jit_cur + (seq_body ? sizeof(body) : 0u);
            uint8_t *slot = code + (size_t)cur * 64u;
            if (seq_body) memcpy(slot + jit_cur, body, sizeof(body));
            if (i + 1 < blocks) {
                unsigned nxt = order[i + 1];
                size_t jit_nxt = seq_body ? ((size_t)((nxt * 13u) & 15u)) : 0u;
                int64_t rel = (int64_t)((size_t)nxt * 64u + jit_nxt) - (int64_t)((size_t)cur * 64u + jmp_off + 5u);
                slot[jmp_off] = 0xE9; /* JMP rel32 */
                int32_t rel32 = (int32_t)rel;
                memcpy(slot + jmp_off + 1, &rel32, 4);
            } else {
                slot[jmp_off] = 0xC3; /* RET */
            }
        }
        typedef void (*fn_t)(void);
        size_t jit0 = seq_body ? ((size_t)((order[0] * 13u) & 15u)) : 0u;
        fn_t entry = (fn_t)(code + (size_t)order[0] * 64u + jit0);
        uint64_t target_jumps = (kib <= 512) ? 6000000ull : 3000000ull;
        uint64_t calls = target_jumps / blocks;
        if (calls < 4) calls = 4;
        uint64_t wcalls = (calls > 16) ? 16 : calls;
        for (uint64_t c = 0; c < wcalls; ++c) entry();
        for (int r = 0; r < 5; ++r) {
            uint64_t s = thread_cpu_ns();
            for (uint64_t c = 0; c < calls; ++c) entry();
            uint64_t e = thread_cpu_ns();
            printf("%s,%u,%d,%.5f\n", label, kib, r, (double)(e - s) / (double)(calls * blocks));
        }
        free(order);
        munmap(code, bytes);
    }
}

static void run_axis2_frontend(int cpu) { run_axis2_frontend_impl(cpu, 0, "fe_code"); }
static void run_axis2_frontend_seq(int cpu) { run_axis2_frontend_impl(cpu, 1, "fe_seq"); }

/* ==================== AXIS 3: Branch Misprediction Penalty ==================== */
__attribute__((noinline))
static uint64_t branch_loop(const uint8_t *bits, size_t mask, uint64_t steps) {
    uint64_t acc = 1;
    for (uint64_t i = 0; i < steps; ++i) {
        if (bits[i & mask]) {
            acc = acc * 3 + 7;
        } else {
            acc = acc ^ (i + 13);
        }
    }
    return acc;
}

static void run_axis3_branch(int cpu) {
    pin_cpu(cpu);
    const size_t n = 65536; /* 64 KiB fits comfortably in L2, no DRAM noise */
    uint8_t *rand_bits = (uint8_t *)malloc(n);
    uint8_t *const_bits = (uint8_t *)malloc(n);
    uint32_t seed = 1357911u;
    for (size_t i = 0; i < n; ++i) {
        rand_bits[i] = (uint8_t)(rand32(&seed) & 1u);
        const_bits[i] = 1u;
    }
    uint64_t steps = 20000000ull;
    volatile uint64_t sink = 0;
    sink ^= branch_loop(const_bits, n - 1, 2000000ull);
    sink ^= branch_loop(rand_bits, n - 1, 2000000ull);
    for (int r = 0; r < 5; ++r) {
        uint64_t s0 = thread_cpu_ns();
        sink ^= branch_loop(const_bits, n - 1, steps);
        uint64_t e0 = thread_cpu_ns();
        uint64_t s1 = thread_cpu_ns();
        sink ^= branch_loop(rand_bits, n - 1, steps);
        uint64_t e1 = thread_cpu_ns();
        double hit_ns = (double)(e0 - s0) / (double)steps;
        double rand_ns = (double)(e1 - s1) / (double)steps;
        /* ~50% mispredict rate -> penalty per mispredict ~ 2 * (rand_ns - hit_ns) */
        printf("br_hit,0,%d,%.5f\n", r, hit_ns);
        printf("br_misp_pen,0,%d,%.5f\n", r, 2.0 * (rand_ns - hit_ns));
    }
    free(rand_bits);
    free(const_bits);
    if (sink == 42) fprintf(stderr, "s\n");
}

/* ==================== AXIS 4: Core Scalar / FP / AVX2 / AVX-512 + 4-Core Freq ==================== */
__attribute__((noinline))
static uint64_t kernel_int_dep(uint64_t x, uint64_t steps) {
    for (uint64_t i = 0; i < steps; ++i) {
        x = x * 6364136223846793005ull + 1442695040888963407ull;
        x ^= x >> 17;
    }
    return x;
}

__attribute__((noinline))
static uint64_t kernel_int_tp(uint64_t x, uint64_t steps) {
    uint64_t a = x ^ 1, b = x ^ 2, c = x ^ 3, d = x ^ 4;
    for (uint64_t i = 0; i < steps; ++i) {
        a = a * 3 + i; b = b * 5 + i; c = c * 7 + i; d = d * 11 + i;
    }
    return a ^ b ^ c ^ d;
}

/* Balanced superscalar width probe: 6 independent mixed ADD/XOR/L1-LOAD/L1-STORE ops per iter.
 * Exercises ALL execution ports + load/store AGUs -> directly measures 4-wide (SKX) vs 5-wide (ICX) vs 6-wide (SPR)! */
__attribute__((noinline))
static uint64_t kernel_mix_width(uint64_t *buf, uint64_t x, uint64_t steps) {
    uint64_t a = x + 1, b = x + 2, c = x + 3, d = x + 4, e = x + 5, f = x + 6;
    for (uint64_t i = 0; i < steps; ++i) {
        size_t idx = (size_t)(i & 255u);
        uint64_t v0 = buf[idx];
        uint64_t v1 = buf[(idx + 64u) & 255u];
        a += v0 ^ i;
        b ^= v1 + i;
        c += a ^ 0x9e3779b97f4a7c15ull;
        d ^= b + 0x517cc1b727220a95ull;
        e += (i << 1) ^ 0x1234567ull;
        f ^= (i >> 1) + 0x7654321ull;
        buf[(idx + 128u) & 255u] = a ^ b;
    }
    return a ^ b ^ c ^ d ^ e ^ f;
}

/* Bursty 25% duty-cycle frequency probe (5ms compute / 15ms sleep x 25 rounds) -> captures powersave governor! */
static void run_freq_duty25(int cpus[4]) {
    struct timespec slp = {0, 15000000L}; /* 15 ms sleep */
    volatile uint64_t sink = 0;
    pin_cpu(cpus[0]);
    for (int r = 0; r < 25; ++r) {
        uint64_t s = thread_cpu_ns();
        sink ^= kernel_int_dep(12345ull + r, 2500000ull);
        uint64_t e = thread_cpu_ns();
        if (r >= 5) printf("duty25_step,1,%d,%.5f\n", r - 5, (double)(e - s) / 2500000.0);
        nanosleep(&slp, NULL);
    }
    if (sink == 42) fprintf(stderr, "s\n");
}

__attribute__((noinline))
static double kernel_fp_tp(double x, uint64_t steps) {
    double a = x + 1.1, b = x + 2.2, c = x + 3.3, d = x + 4.4;
    for (uint64_t i = 0; i < steps; ++i) {
        a = a * 1.0000001 + 0.000001;
        b = b * 1.0000002 + 0.000002;
        c = c * 1.0000003 + 0.000003;
        d = d * 1.0000004 + 0.000004;
    }
    return a + b + c + d;
}

__attribute__((noinline, target("avx2,fma")))
static double kernel_avx2_tp(uint64_t steps) {
    __m256d a = _mm256_set1_pd(1.0001), b = _mm256_set1_pd(1.0002);
    __m256d c = _mm256_set1_pd(1.0003), d = _mm256_set1_pd(1.0004);
    __m256d m = _mm256_set1_pd(1.00000001), k = _mm256_set1_pd(0.0000001);
    for (uint64_t i = 0; i < steps; ++i) {
        a = _mm256_fmadd_pd(a, m, k);
        b = _mm256_fmadd_pd(b, m, k);
        c = _mm256_fmadd_pd(c, m, k);
        d = _mm256_fmadd_pd(d, m, k);
    }
    double out[4];
    _mm256_storeu_pd(out, _mm256_add_pd(_mm256_add_pd(a, b), _mm256_add_pd(c, d)));
    return out[0] + out[1] + out[2] + out[3];
}

__attribute__((noinline, target("avx512f")))
static double kernel_avx512_tp(uint64_t steps) {
    __m512d a = _mm512_set1_pd(1.0001), b = _mm512_set1_pd(1.0002);
    __m512d c = _mm512_set1_pd(1.0003), d = _mm512_set1_pd(1.0004);
    __m512d m = _mm512_set1_pd(1.00000001), k = _mm512_set1_pd(0.0000001);
    for (uint64_t i = 0; i < steps; ++i) {
        a = _mm512_fmadd_pd(a, m, k);
        b = _mm512_fmadd_pd(b, m, k);
        c = _mm512_fmadd_pd(c, m, k);
        d = _mm512_fmadd_pd(d, m, k);
    }
    double out[8];
    _mm512_storeu_pd(out, _mm512_add_pd(_mm512_add_pd(a, b), _mm512_add_pd(c, d)));
    return out[0] + out[4];
}

typedef struct {
    int cpu;
    int mode; /* 0=int_dep, 1=int_tp, 2=fp_tp, 3=avx2, 4=avx512 */
    uint64_t steps;
    pthread_barrier_t *bar;
    double ns_per_step;
} core_arg_t;

static void *core_worker(void *arg) {
    core_arg_t *p = (core_arg_t *)arg;
    pin_cpu(p->cpu);
    pthread_barrier_wait(p->bar);
    uint64_t s = thread_cpu_ns();
    volatile double ds = 0;
    volatile uint64_t us = 0;
    if (p->mode == 0) us = kernel_int_dep(12345ull + p->cpu, p->steps);
    else if (p->mode == 1) us = kernel_int_tp(12345ull + p->cpu, p->steps);
    else if (p->mode == 2) ds = kernel_fp_tp(1.5 + p->cpu, p->steps);
    else if (p->mode == 3) ds = kernel_avx2_tp(p->steps);
    else if (p->mode == 4) ds = kernel_avx512_tp(p->steps);
    else if (p->mode == 5) {
        uint64_t buf[256];
        for (int i = 0; i < 256; ++i) buf[i] = (uint64_t)i * 1315423911ull + 7ull;
        us = kernel_mix_width(buf, 12345ull + p->cpu, p->steps);
    }
    uint64_t e = thread_cpu_ns();
    p->ns_per_step = (double)(e - s) / (double)p->steps;
    if (us == 42 && ds == 42.0) fprintf(stderr, "s\n");
    pthread_barrier_wait(p->bar);
    return NULL;
}

static void run_core_mode(const char *label, int mode, int nthr, int cpus[4], uint64_t steps) {
    pthread_t th[4];
    core_arg_t args[4];
    pthread_barrier_t bar;
    pthread_barrier_init(&bar, NULL, nthr);
    for (int r = 0; r < 5; ++r) {
        for (int k = 0; k < nthr; ++k) {
            args[k].cpu = cpus[k];
            args[k].mode = mode;
            args[k].steps = steps;
            args[k].bar = &bar;
        }
        for (int k = 0; k < nthr; ++k) pthread_create(&th[k], NULL, core_worker, &args[k]);
        for (int k = 0; k < nthr; ++k) pthread_join(th[k], NULL);
        double avg = 0;
        for (int k = 0; k < nthr; ++k) avg += args[k].ns_per_step;
        printf("%s,%d,%d,%.5f\n", label, nthr, r, avg / nthr);
    }
    pthread_barrier_destroy(&bar);
}

/* ==================== AXIS 5: 4-Core Atomic Coherence / Lock Transfer ==================== */
typedef struct {
    int cpu;
    int id;
    int nthr;
    uint64_t iters;
    volatile uint64_t *turn;
    pthread_barrier_t *bar;
    double ns_per_handoff;
} sync_arg_t;

static void *sync_worker(void *arg) {
    sync_arg_t *p = (sync_arg_t *)arg;
    pin_cpu(p->cpu);
    pthread_barrier_wait(p->bar);
    uint64_t s = mono_ns();
    for (uint64_t i = 0; i < p->iters; ++i) {
        uint64_t target = i * (uint64_t)p->nthr + (uint64_t)p->id;
        while (__atomic_load_n(p->turn, __ATOMIC_ACQUIRE) != target) {
            __builtin_ia32_pause();
        }
        __atomic_store_n(p->turn, target + 1, __ATOMIC_RELEASE);
    }
    uint64_t e = mono_ns();
    p->ns_per_handoff = (double)(e - s) / (double)(p->iters * (uint64_t)p->nthr);
    pthread_barrier_wait(p->bar);
    return NULL;
}

static void run_axis5_sync(int cpus[4]) {
    uint64_t *turn = NULL;
    if (posix_memalign((void **)&turn, 64, 64)) exit(1);
    pthread_t th[4];
    sync_arg_t args[4];
    pthread_barrier_t bar;
    pthread_barrier_init(&bar, NULL, 4);
    for (int r = 0; r < 5; ++r) {
        *turn = 0;
        for (int k = 0; k < 4; ++k) {
            args[k].cpu = cpus[k]; args[k].id = k; args[k].nthr = 4;
            args[k].iters = 200000ull; args[k].turn = turn; args[k].bar = &bar;
        }
        for (int k = 0; k < 4; ++k) pthread_create(&th[k], NULL, sync_worker, &args[k]);
        for (int k = 0; k < 4; ++k) pthread_join(th[k], NULL);
        printf("sync_pingpong4,4,%d,%.5f\n", r, args[0].ns_per_handoff);
    }
    free(turn);
    pthread_barrier_destroy(&bar);
}

int main(int argc, char **argv) {
    if (argc < 6) {
        fprintf(stderr, "usage: %s <mode> c0 c1 c2 c3\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1];
    if (strcmp(mode, "mem_joint") == 0 && argc >= 8) {
        run_mem_joint_roi(atoi(argv[2]), (unsigned)atoi(argv[3]), (unsigned)atoi(argv[4]),
                          strtoull(argv[5], NULL, 10), argv[6], argv[7]);
        return 0;
    }
    int cpus[4] = {atoi(argv[2]), atoi(argv[3]), atoi(argv[4]), atoi(argv[5])};
    if (strcmp(mode, "mem") == 0) run_axis1_mem(cpus[0]);
    else if (strcmp(mode, "bw4") == 0) run_axis1_bw4(cpus);
    else if (strcmp(mode, "fe") == 0) run_axis2_frontend(cpus[0]);
    else if (strcmp(mode, "fe_seq") == 0) run_axis2_frontend_seq(cpus[0]);
    else if (strcmp(mode, "br") == 0) run_axis3_branch(cpus[0]);
    else if (strcmp(mode, "core_int_1c") == 0) {
        run_core_mode("int_dep", 0, 1, cpus, 50000000ull);
        run_core_mode("int_tp", 1, 1, cpus, 80000000ull);
        run_core_mode("fp_tp", 2, 1, cpus, 50000000ull);
    } else if (strcmp(mode, "core_int_4c") == 0) {
        run_core_mode("int_dep", 0, 4, cpus, 50000000ull);
        run_core_mode("int_tp", 1, 4, cpus, 80000000ull);
        run_core_mode("fp_tp", 2, 4, cpus, 50000000ull);
    } else if (strcmp(mode, "core_avx2_4c") == 0) {
        if (__builtin_cpu_supports("avx2")) run_core_mode("avx2_tp", 3, 4, cpus, 80000000ull);
    } else if (strcmp(mode, "core_avx512_4c") == 0) {
        if (__builtin_cpu_supports("avx512f")) run_core_mode("avx512_tp", 4, 4, cpus, 80000000ull);
    } else if (strcmp(mode, "core_width_4c") == 0) {
        run_core_mode("mix_width", 5, 4, cpus, 80000000ull);
    } else if (strcmp(mode, "freq_duty25") == 0) {
        run_freq_duty25(cpus);
    } else if (strcmp(mode, "sync4") == 0) {
        run_axis5_sync(cpus);
    } else {
        fprintf(stderr, "unknown mode %s\n", mode);
        return 3;
    }
    return 0;
}
