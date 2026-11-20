extern "C" {
#include "perf_dlfilter.h"
struct perf_dlfilter_fns perf_dlfilter_fns;
}
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <cstdint>
struct State {
    std::string output;
    uint64_t samples = 0, weighted = 0, errors = 0;
    std::unordered_map<uint64_t, uint64_t> code;
};
extern "C" int start(void **data, void *ctx) {
    int count;
    char **args = perf_dlfilter_fns.args(ctx, &count);
    if (count != 1) return -1;
    auto *s = new State;
    s->output = args[0];
    *data = s;
    return 0;
}
extern "C" int filter_event(void *data, const perf_dlfilter_sample *p, void *) {
    auto *s = static_cast<State *>(data);
    if (p->event && !strncmp(p->event, "instructions", 12)) {
        s->samples++;
        s->weighted += p->period;
        s->code[p->ip / 64] += p->period;
    } else if (p->event && strstr(p->event, "error")) {
        s->errors++;
    }
    return 1;
}
extern "C" int stop(void *data, void *) {
    auto *s = static_cast<State *>(data);
    FILE *f = fopen(s->output.c_str(), "wx");
    if (!f) { delete s; return -1; }
    fprintf(f, "{\"samples\":%llu,\"instructions\":%llu,\"errors\":%llu,\"code64\":[",
            (unsigned long long)s->samples, (unsigned long long)s->weighted, (unsigned long long)s->errors);
    bool first = true;
    for (auto [address, count] : s->code) {
        fprintf(f, "%s[%llu,%llu]", first ? "" : ",",
                (unsigned long long)(address * 64), (unsigned long long)count);
        first = false;
    }
    fprintf(f, "]}\n");
    fclose(f);
    delete s;
    return 0;
}
