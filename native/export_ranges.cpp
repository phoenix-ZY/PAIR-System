extern "C" {
#include "perf_dlfilter.h"
struct perf_dlfilter_fns perf_dlfilter_fns;
}
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
#include <unordered_set>
#include <vector>

struct Range {
    uint64_t start, end;
    std::string prefix;
};
struct State {
    std::vector<Range> ranges;
    size_t current = 0;
    uint64_t n = 0, previous = 0;
    FILE *ips = nullptr, *codes = nullptr, *bins = nullptr;
    std::unordered_set<uint64_t> seen;
};

static void close_range(State *s) {
    if (s->ips) fclose(s->ips);
    if (s->codes) fclose(s->codes);
    if (s->bins) fclose(s->bins);
    s->ips = s->codes = s->bins = nullptr;
    s->seen.clear();
}

extern "C" int start(void **data, void *ctx) {
    int count;
    char **args = perf_dlfilter_fns.args(ctx, &count);
    if (count != 1) return -1;
    auto *s = new State;
    std::ifstream input(args[0]);
    std::string line;
    while (std::getline(input, line)) {
        std::istringstream row(line);
        Range r;
        if (!(row >> r.start >> r.end >> r.prefix) || r.start >= r.end ||
            (!s->ranges.empty() && r.start < s->ranges.back().end)) {
            delete s;
            return -1;
        }
        s->ranges.push_back(r);
    }
    if (s->ranges.empty()) { delete s; return -1; }
    *data = s;
    return 0;
}

extern "C" int filter_event(void *data, const perf_dlfilter_sample *p, void *ctx) {
    auto *s = static_cast<State *>(data);
    if (!p->event || strncmp(p->event, "instructions", 12)) return 1;
    if (p->period != 1) return -1;
    s->n++;
    const auto &r = s->ranges[s->current];
    if (s->n <= r.start) return 1;
    if (!s->ips) {
        s->ips = fopen((r.prefix + ".ips.bin").c_str(), "wbx");
        s->codes = fopen((r.prefix + ".codes.tsv").c_str(), "wx");
        s->bins = fopen((r.prefix + ".bins.csv").c_str(), "wx");
        if (!s->ips || !s->codes || !s->bins) return -1;
        fprintf(s->bins, "end,instructions,cycles,time,previous_end\n");
        s->previous = 0;
    }
    fwrite(&p->ip, 8, 1, s->ips);
    if (s->seen.insert(p->ip).second) {
        unsigned length = 0;
        const auto *code = static_cast<const unsigned char *>(perf_dlfilter_fns.insn(ctx, &length));
        fprintf(s->codes, "%llu\t", (unsigned long long)p->ip);
        if (code) for (unsigned i = 0; i < length && i < 15; i++) fprintf(s->codes, "%02x", code[i]);
        fputc('\n', s->codes);
    }
    if (p->cyc_cnt) {
        fprintf(s->bins, "%llu,%llu,%llu,%llu,%llu\n",
                (unsigned long long)(s->n - r.start), (unsigned long long)p->insn_cnt,
                (unsigned long long)p->cyc_cnt, (unsigned long long)p->time,
                (unsigned long long)s->previous);
        s->previous = s->n - r.start;
    }
    if (s->n == r.end) {
        close_range(s);
        s->current++;
        if (s->current == s->ranges.size()) std::exit(0);
    }
    return 1;
}

extern "C" int stop(void *data, void *) {
    auto *s = static_cast<State *>(data);
    close_range(s);
    bool complete = s->current == s->ranges.size();
    delete s;
    return complete ? 0 : -1;
}

