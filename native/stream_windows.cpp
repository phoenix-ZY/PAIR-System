extern "C" {
#include "perf_dlfilter.h"
struct perf_dlfilter_fns perf_dlfilter_fns;
}
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

struct State {
    FILE *windows = nullptr;
    std::string summary_path;
    uint64_t instructions = 0, accounted = 0, cycles = 0, errors = 0;
    uint64_t previous_end = 0, block_start = 0, block_cycles = 0;
    uint64_t window_start = 0, window_time = 0, emitted = 0, resets = 0;
    int tid = -1;
    bool synchronized = false;
    std::vector<uint64_t> edges, counts;
    std::unordered_map<uint64_t, uint64_t> histogram;
};

static void reset(State *s, uint64_t time) {
    s->previous_end = s->block_start = s->window_start = s->instructions;
    s->block_cycles = 0;
    s->window_time = time;
    s->edges = {s->instructions};
    s->counts.clear();
    s->histogram.clear();
    s->resets++;
}

extern "C" int start(void **data, void *ctx) {
    int count;
    char **args = perf_dlfilter_fns.args(ctx, &count);
    if (count != 1) return -1;
    auto *s = new State;
    s->summary_path = std::string(args[0]) + ".summary.json";
    s->windows = fopen((std::string(args[0]) + ".windows.jsonl").c_str(), "wx");
    if (!s->windows) { delete s; return -1; }
    *data = s;
    return 0;
}

extern "C" int filter_event(void *data, const perf_dlfilter_sample *p, void *) {
    auto *s = static_cast<State *>(data);
    if (!p->event || strncmp(p->event, "instructions", 12)) {
        if (p->event && strstr(p->event, "error")) s->errors++;
        return 1;
    }
    if (s->tid == -1) s->tid = p->tid;
    if (s->tid != p->tid || p->period != 1) return -1;
    s->instructions++;
    s->accounted += p->insn_cnt;
    s->cycles += p->cyc_cnt;
    const unsigned discontinuity = PERF_DLFILTER_FLAG_TRACE_BEGIN | PERF_DLFILTER_FLAG_TRACE_END |
        PERF_DLFILTER_FLAG_ASYNC | PERF_DLFILTER_FLAG_SYSCALLRET | PERF_DLFILTER_FLAG_INTERRUPT;
    if (p->flags & discontinuity) s->synchronized = false;
    if (!s->synchronized) {
        if (p->cyc_cnt) {
            reset(s, p->time);
            s->synchronized = true;
        }
        return 1;
    }
    s->histogram[p->ip / 64]++;
    if (!p->cyc_cnt) return 1;
    if (s->instructions - s->previous_end != p->insn_cnt) {
        reset(s, p->time);
        return 1;
    }
    s->previous_end = s->instructions;
    s->block_cycles += p->cyc_cnt;
    if (s->instructions - s->block_start < 4096) return 1;
    s->edges.push_back(s->instructions);
    s->counts.push_back(s->block_cycles);
    s->block_start = s->instructions;
    s->block_cycles = 0;
    if (s->counts.size() < 32) return 1;
    uint64_t total = 0;
    for (auto value : s->counts) total += value;
    fprintf(s->windows, "{\"start\":%llu,\"end\":%llu,\"start_time\":%llu,\"end_time\":%llu,"
            "\"instructions\":%llu,\"cycles\":%llu,\"edges\":[",
            (unsigned long long)s->window_start, (unsigned long long)s->instructions,
            (unsigned long long)s->window_time, (unsigned long long)p->time,
            (unsigned long long)(s->instructions - s->window_start), (unsigned long long)total);
    for (size_t i = 0; i < s->edges.size(); i++)
        fprintf(s->windows, "%s%llu", i ? "," : "", (unsigned long long)s->edges[i]);
    fprintf(s->windows, "],\"block_cycles\":[");
    for (size_t i = 0; i < s->counts.size(); i++)
        fprintf(s->windows, "%s%llu", i ? "," : "", (unsigned long long)s->counts[i]);
    fprintf(s->windows, "],\"code64\":[");
    bool first = true;
    for (auto [address, count] : s->histogram) {
        fprintf(s->windows, "%s[%llu,%llu]", first ? "" : ",",
                (unsigned long long)(address * 64), (unsigned long long)count);
        first = false;
    }
    fprintf(s->windows, "]}\n");
    s->emitted++;
    reset(s, p->time);
    return 1;
}

extern "C" int stop(void *data, void *) {
    auto *s = static_cast<State *>(data);
    fclose(s->windows);
    FILE *f = fopen(s->summary_path.c_str(), "wx");
    if (!f) return -1;
    fprintf(f, "{\"instructions\":%llu,\"accounted_instructions\":%llu,\"cycles\":%llu,"
            "\"errors\":%llu,\"tid\":%d,\"windows\":%llu,\"resets\":%llu}\n",
            (unsigned long long)s->instructions, (unsigned long long)s->accounted,
            (unsigned long long)s->cycles, (unsigned long long)s->errors, s->tid,
            (unsigned long long)s->emitted, (unsigned long long)s->resets);
    fclose(f);
    delete s;
    return 0;
}

