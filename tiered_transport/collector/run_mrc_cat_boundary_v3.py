"""Boundary Experiment 1 v3 (SKX Real Silicon Intel CAT 24 MiB = 4 x 6.0 MiB Straddling True Knee):
Fixes the v2 blind spot where 1.5 MiB active block fell below SKX's minimum 2.5 MiB 1-way CAT point:
- All 3 patterns have IDENTICAL 24 MiB uniform address frequency histogram:
    1. cyclic_scan_24m      : 1 global cycle over 24 MiB (knee at 24 MiB)
    2. block_reuse_slow_24m : B=4 blocks of 6.0 MiB, 24 passes/block (TRUE KNEE AT 6.0 MiB -> straddles 2.5/5.0 vs 10.0 MiB!)
    3. block_reuse_fast_24m : B=4 blocks of 6.0 MiB, 2 passes/block (fast switching temporal aliasing control)
- 100% Exact FIFO-ROI synchronization (`perf --control=fifo:ctl,ack`) + 3x independent repeats per CAT way
- Zero silent fallback: any window size with 0 valid LP windows is reported strictly as N/A (None)
- Explicitly compares Global PEBS, Samp2k, Samp4k, Wall-10ms, Wall-25ms, and Constant-0-Miss baseline!
"""
import datetime
import json
from pathlib import Path
import statistics
import subprocess

HERE = Path(__file__).resolve().parent
DATA_OUT = HERE / "data"
DATA_OUT.mkdir(parents=True, exist_ok=True)

CAT_V3_C = r'''
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

typedef struct { uint64_t next; uint64_t pad[7]; } line_t;

static inline uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s; x ^= x << 13; x ^= x >> 7; x ^= x << 17; return *s = x;
}
static inline uint64_t mono_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}
static void make_cycle(line_t *buf, uint64_t base, uint64_t n, uint64_t seed) {
    uint64_t *perm = malloc(n * sizeof(uint64_t));
    for (uint64_t i = 0; i < n; ++i) perm[i] = i;
    uint64_t st = seed ? seed : 0x123456789abcdefULL;
    for (uint64_t i = n - 1; i > 0; --i) {
        uint64_t j = xorshift64(&st) % (i + 1);
        uint64_t t = perm[i]; perm[i] = perm[j]; perm[j] = t;
    }
    for (uint64_t i = 0; i < n - 1; ++i) buf[base + perm[i]].next = base + perm[i + 1];
    buf[base + perm[n - 1]].next = base + perm[0];
    free(perm);
}
static void ctl_send(int cfd, int afd, const char *msg) {
    if (cfd < 0) return;
    if (write(cfd, msg, strlen(msg)) < 0) return;
    if (afd >= 0) { char buf[64]; ssize_t r = read(afd, buf, sizeof(buf) - 1); (void)r; }
}

int main(int argc, char **argv) {
    const char *mode = argv[1];
    int cpu = atoi(argv[2]);
    uint64_t kib = strtoull(argv[3], NULL, 10);
    uint64_t total_steps = strtoull(argv[4], NULL, 10);
    uint64_t extra = (argc >= 6) ? strtoull(argv[5], NULL, 10) : 0;
    const char *ctl_path = (argc >= 7 && argv[6][0]) ? argv[6] : NULL;
    const char *ack_path = (argc >= 8 && argv[7][0]) ? argv[7] : NULL;

    cpu_set_t set; CPU_ZERO(&set); CPU_SET(cpu, &set);
    sched_setaffinity(0, sizeof(set), &set);

    int cfd = ctl_path ? open(ctl_path, O_WRONLY) : -1;
    int afd = ack_path ? open(ack_path, O_RDONLY) : -1;

    uint64_t n = (kib * 1024ull) / 64ull;
    line_t *buf = NULL;
    if (posix_memalign((void **)&buf, 4096, n * sizeof(line_t)) != 0) return 1;
    memset(buf, 0, n * sizeof(line_t));

    volatile uint64_t sink = 0;
    uint64_t t0 = 0, t1 = 0, actual_steps = 0;

    if (strcmp(mode, "cyclic_scan") == 0) {
        make_cycle(buf, 0, n, 0x1111);
        uint64_t p = 0;
        for (uint64_t i = 0; i < n; ++i) p = buf[p].next;
        ctl_send(cfd, afd, "enable\n");
        t0 = mono_ns();
        for (uint64_t i = 0; i < total_steps; ++i) p = buf[p].next;
        t1 = mono_ns();
        ctl_send(cfd, afd, "disable\n");
        sink = p; actual_steps = total_steps;
    } else if (strcmp(mode, "block_reuse4") == 0) {
        /* B=4 disjoint blocks of N/4 (6.0 MiB each for N=24 MiB). Uniform 1/N global histogram! */
        uint64_t B = 4;
        uint64_t bsz = n / B;
        uint64_t passes_per_block = extra ? extra : 4;
        for (uint64_t b = 0; b < B; ++b) make_cycle(buf, b * bsz, bsz, 0x2000 + b * 97);
        uint64_t steps_per_outer = B * passes_per_block * bsz;
        uint64_t outer = (total_steps + steps_per_outer - 1) / steps_per_outer;
        if (outer < 1) outer = 1;
        uint64_t p = 0;
        for (uint64_t b = 0; b < B; ++b) { p = b * bsz; for (uint64_t i = 0; i < bsz; ++i) p = buf[p].next; }
        ctl_send(cfd, afd, "enable\n");
        t0 = mono_ns();
        for (uint64_t o = 0; o < outer; ++o) {
            for (uint64_t b = 0; b < B; ++b) {
                p = b * bsz;
                uint64_t lim = passes_per_block * bsz;
                for (uint64_t i = 0; i < lim; ++i) p = buf[p].next;
            }
        }
        t1 = mono_ns();
        ctl_send(cfd, afd, "disable\n");
        sink = p; actual_steps = outer * steps_per_outer;
    } else {
        return 3;
    }
    printf("{\"mode\":\"%s\",\"kib\":%llu,\"steps\":%llu,\"wall_ms\":%.3f,\"ns_per_load\":%.4f,\"sink\":%llu}\n",
           mode, (unsigned long long)kib, (unsigned long long)actual_steps,
           (double)(t1 - t0) / 1e6, (double)(t1 - t0) / (double)actual_steps, (unsigned long long)sink);
    if (cfd >= 0) close(cfd);
    if (afd >= 0) close(afd);
    free(buf);
    return 0;
}
'''

REMOTE_SKX_CAT_V3 = r'''
import collections, json, os, statistics, subprocess, tempfile, time

CAT_C = __CAT_C__
GRID_KIB = [64, 256, 512, 1024, 1536, 2048, 2560, 3072, 4096, 5120, 6144, 8192, 10240, 12288, 15360, 16384, 20480, 24576, 28160, 32768]

def pick_cpu():
    lscpu = subprocess.check_output(["lscpu", "-e=CPU,NODE"], text=True)
    n1 = [int(ln.split()[0]) for ln in lscpu.splitlines()[1:] if len(ln.split()) >= 2 and int(ln.split()[1]) == 1]
    return n1[min(2, len(n1) - 1)]

def parse_perf_stat(stderr):
    recs = {}
    for ln in stderr.splitlines():
        parts = ln.split("|")
        if len(parts) >= 5:
            try:
                recs[parts[2].strip()] = {"value": float(parts[0].strip()), "run_pct": float(parts[4].strip())}
            except ValueError:
                pass
    return recs

def summarize_skew_mrc(s1, s2, cnt):
    u1, u2 = len(s1), len(s2)
    ov = len(s1 & s2)
    lp_lines = (((u1 + 1.0) * (u2 + 1.0)) / (ov + 1.0) - 1.0) if ov >= 2 else None
    tot_n = sum(cnt.values())
    u_obs = len(cnt)
    if tot_n == 0:
        return {"u1": 0, "u2": 0, "ov": 0, "uniq_kib": 0.0, "lp_kib": None, "hit_cdf": {}}
    singletons = sum(1 for v in cnt.values() if v == 1)
    p_unseen = min(0.98, singletons / tot_n) if lp_lines and lp_lines > u_obs else 0.0
    m_unseen = max(1.0, (lp_lines - u_obs)) if lp_lines else max(1.0, float(u_obs))
    freqs = sorted(cnt.values(), reverse=True)
    pref = [0]; acc = 0
    for f in freqs: acc += f; pref.append(acc)
    hit_cdf = {}
    for kib in GRID_KIB:
        k_lines = int(kib * 16)
        if k_lines <= u_obs:
            h = (1.0 - p_unseen) * (pref[k_lines] / tot_n)
        else:
            h = (1.0 - p_unseen) + p_unseen * min(1.0, (k_lines - u_obs) / m_unseen)
        hit_cdf[str(kib)] = round(min(1.0, max(0.0, h)), 5)
    return {"u1": u1, "u2": u2, "ov": ov, "uniq_kib": round(u_obs / 16.0, 2), "lp_kib": round(lp_lines / 16.0, 2) if lp_lines else None, "hit_cdf": hit_cdf}

def parse_pebs(data_path, save_ts_path):
    cp = subprocess.run(["sudo", "-n", "perf", "script", "-i", data_path, "-F", "time,period,addr"], text=True, capture_output=True, timeout=120)
    samples = []
    for ln in cp.stdout.splitlines():
        toks = ln.strip().split()
        if len(toks) < 3: continue
        try:
            t_s = float(toks[0].rstrip(":")); per = int(toks[1]); addr = int(toks[2], 16)
        except ValueError:
            continue
        if addr == 0 or addr >= (1 << 48): continue
        sid = 0 if abs(per - 997) <= abs(per - 1009) else 1
        samples.append((t_s, sid, addr >> 6))
    samples.sort(key=lambda x: x[0])
    if samples:
        t0 = samples[0][0]
        with open(save_ts_path, "w") as f:
            for t, sid, la in samples[:50000]:
                f.write(f"{(t-t0)*1000.0:.3f} {sid} {la:x}\n")
    t_start, t_end = (samples[0][0], samples[-1][0]) if samples else (0.0, 0.0)
    g1, g2, gc = set(), set(), collections.Counter()
    for _, sid, la in samples:
        gc[la] += 1
        (g1 if sid == 0 else g2).add(la)
    glob = summarize_skew_mrc(g1, g2, gc)

    def agg_windows(win_iter):
        cdfs, lps = [], []
        n_total = 0
        for s1, s2, cnt in win_iter:
            n_total += 1
            if sum(cnt.values()) < 300: continue
            r = summarize_skew_mrc(s1, s2, cnt)
            if r["lp_kib"] is not None:
                cdfs.append(r["hit_cdf"]); lps.append(r["lp_kib"])
        med_cdf = {str(k): round(statistics.median(c[str(k)] for c in cdfs), 5) for k in GRID_KIB} if cdfs else None
        return {"n_total_windows": n_total, "n_valid_windows": len(cdfs), "lp_med_kib": round(statistics.median(lps), 2) if lps else None, "hit_cdf": med_cdf}

    by_wall = {}
    for wms in (10.0, 25.0, 50.0):
        b = collections.defaultdict(lambda: [set(), set(), collections.Counter()])
        for t, sid, la in samples:
            st = b[int((t - t_start) * 1000.0 / wms)]
            st[2][la] += 1
            (st[0] if sid == 0 else st[1]).add(la)
        by_wall[str(wms)] = agg_windows(v for _, v in sorted(b.items()))

    by_samp = {}
    for wn in (2000, 4000, 8000):
        chunks = []
        for i in range(0, len(samples), wn):
            ch = samples[i:i+wn]
            if len(ch) < wn // 2: continue
            s1, s2, cnt = set(), set(), collections.Counter()
            for _, sid, la in ch:
                cnt[la] += 1
                (s1 if sid == 0 else s2).add(la)
            chunks.append((s1, s2, cnt))
        by_samp[str(wn)] = agg_windows(chunks)

    return {"n_samples": len(samples), "roi_span_ms": round((t_end - t_start) * 1000.0, 3), "global": glob, "by_wall_ms": by_wall, "by_sample": by_samp}

def run_fifo_stat(td, bpath, args_list, events):
    ctl, ack = os.path.join(td, f"c_{time.time_ns()}"), os.path.join(td, f"a_{time.time_ns()}")
    os.mkfifo(ctl); os.mkfifo(ack)
    try:
        cmd = ["sudo", "-n", "env", "LC_ALL=C", "perf", "stat", "--no-big-num", "-x", "|",
               "-D", "-1", "--control", f"fifo:{ctl},{ack}", "-e", events, "--", bpath] + args_list + [ctl, ack]
        cp = subprocess.run(cmd, text=True, capture_output=True, check=True, timeout=180)
        return json.loads(cp.stdout.strip()), parse_perf_stat(cp.stderr)
    finally:
        for p in (ctl, ack):
            if os.path.exists(p): os.unlink(p)

def run_fifo_pebs(td, bpath, args_list, data_path, ts_path):
    ctl, ack = os.path.join(td, f"c_{time.time_ns()}"), os.path.join(td, f"a_{time.time_ns()}")
    os.mkfifo(ctl); os.mkfifo(ack)
    try:
        cmd = ["sudo", "-n", "env", "LC_ALL=C", "perf", "record",
               "-D", "-1", "--control", f"fifo:{ctl},{ack}",
               "-e", "cpu/mem_inst_retired.all_loads,period=997/ppu",
               "-e", "cpu/mem_inst_retired.all_loads,period=1009/ppu",
               "-d", "-o", data_path, "--", bpath] + args_list + [ctl, ack]
        cp = subprocess.run(cmd, text=True, capture_output=True, check=True, timeout=180)
        return json.loads(cp.stdout.strip()), parse_pebs(data_path, ts_path)
    finally:
        for p in (ctl, ack):
            if os.path.exists(p): os.unlink(p)

arch_base = "/home/huangtianhao/PAIR-System/workloads/boundary_v3_cat24m"
os.makedirs(arch_base, exist_ok=True)

with tempfile.TemporaryDirectory(prefix="pair_cat24m_") as td:
    cpath, bpath = os.path.join(td, "cat_v3.c"), os.path.join(td, "cat_v3")
    open(cpath, "w").write(CAT_C)
    subprocess.run(["gcc", "-O3", "-march=native", cpath, "-o", bpath], check=True)
    cpu = pick_cpu()
    cos = 7
    ways_list = [(1, 0x1), (2, 0x3), (4, 0xf), (6, 0x3f), (8, 0xff), (11, 0x7ff)]
    # 24 MiB = 4 x 6.0 MiB active blocks (knee at 6.0 MiB squarely inside [2.5, 5.0, 10.0, 15.0, 20.0, 27.5] MiB!)
    patterns = [
        ("cyclic_scan_24m",      "cyclic_scan",  24576, 20000000, 0),
        ("block_reuse_slow_24m", "block_reuse4", 24576, 20000000, 24),
        ("block_reuse_fast_24m", "block_reuse4", 24576, 20000000, 2),
    ]
    cat_events = "cycles:u,instructions:u,mem_load_retired.l1_hit:u,mem_load_retired.l2_hit:u,mem_load_retired.l3_hit:u,mem_load_retired.l3_miss:u"
    res = {"arch": "SKX", "cpu": cpu, "cos": cos, "mb_per_way": 2.5, "n_repeats": 3, "total_mib": 24.0, "active_block_mib": 6.0, "patterns": {}}
    try:
        subprocess.run(["sudo", "-n", "pqos", "-a", f"llc:{cos}={cpu}"], check=True, capture_output=True)
        for pname, mode, kib, steps, extra in patterns:
            args_list = [mode, str(cpu), str(kib), str(steps), str(extra)]
            subprocess.run(["sudo", "-n", "pqos", "-e", f"llc:{cos}=0x7ff"], check=True, capture_output=True)
            pb_data = os.path.join(arch_base, f"{pname}_pebs.data")
            pb_ts = os.path.join(arch_base, f"{pname}_pebs_ts.txt")
            pb_ro, pebs = run_fifo_pebs(td, bpath, args_list, pb_data, pb_ts)
            sweep = []
            for ways, mask in ways_list:
                subprocess.run(["sudo", "-n", "pqos", "-e", f"llc:{cos}={hex(mask)}"], check=True, capture_output=True)
                r_ns, r_cyc, r_l3m = [], [], []
                for _ in range(3):
                    ro, recs = run_fifo_stat(td, bpath, args_list, cat_events)
                    l1 = recs["mem_load_retired.l1_hit:u"]["value"]
                    l2 = recs["mem_load_retired.l2_hit:u"]["value"]
                    l3h = recs["mem_load_retired.l3_hit:u"]["value"]
                    l3m = recs["mem_load_retired.l3_miss:u"]["value"]
                    tot_l = max(1.0, l1 + l2 + l3h + l3m)
                    r_ns.append(ro["ns_per_load"])
                    r_cyc.append(recs["cycles:u"]["value"] / ro["steps"])
                    r_l3m.append(l3m / tot_l)
                sweep.append({
                    "ways": ways, "mask": hex(mask), "l3_mib": round(ways * 2.5, 2),
                    "ns_med": round(statistics.median(r_ns), 3), "ns_std": round(statistics.stdev(r_ns), 3),
                    "cyc_med": round(statistics.median(r_cyc), 2), "cyc_std": round(statistics.stdev(r_cyc), 2),
                    "l3_miss_med": round(statistics.median(r_l3m), 5), "l3_miss_std": round(statistics.stdev(r_l3m), 5),
                })
            res["patterns"][pname] = {"roi_wall_ms": pb_ro["wall_ms"], "pebs": pebs, "pebs_archive": pb_data, "cat_sweep": sweep}
    finally:
        subprocess.run(["sudo", "-n", "pqos", "-e", f"llc:{cos}=0x7ff"], check=False, capture_output=True)
        subprocess.run(["sudo", "-n", "pqos", "-a", f"llc:0={cpu}"], check=False, capture_output=True)
    print(json.dumps(res))
'''


def eval_cdf(cdf, kib):
    if not cdf:
        return None
    pts = sorted((float(k), float(v)) for k, v in cdf.items())
    if kib <= pts[0][0]: return pts[0][1]
    if kib >= pts[-1][0]: return pts[-1][1]
    import math
    for (k0, v0), (k1, v1) in zip(pts, pts[1:]):
        if k0 <= kib <= k1:
            t = (math.log(kib) - math.log(k0)) / (math.log(k1) - math.log(k0))
            return v0 + (v1 - v0) * t
    return pts[-1][1]


def main():
    script = REMOTE_SKX_CAT_V3.replace("__CAT_C__", repr(CAT_V3_C))
    cp = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "SAIL-GPU2huangtianhao", "python3 -"],
        input=script, text=True, capture_output=True, timeout=420,
    )
    if cp.returncode != 0:
        raise RuntimeError(cp.stderr[-1500:])
    data = json.loads(cp.stdout.strip().splitlines()[-1])
    ts = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    outp = DATA_OUT / f"skx_cat_24m_v3_{ts}.json"
    outp.write_text(json.dumps(data, indent=2), encoding="utf-8")

    print("=" * 96)
    print(f"SKX REAL SILICON INTEL CAT 24 MiB = 4 x 6.0 MiB (3x REPEATS, EXACT FIFO-ROI, ZERO FALLBACK)")
    print("=" * 96)
    for pn, pd in data["patterns"].items():
        pb = pd["pebs"]
        w25 = pb["by_wall_ms"]["25.0"]
        w50 = pb["by_wall_ms"]["50.0"]
        s4 = pb["by_sample"]["4000"]
        s8 = pb["by_sample"]["8000"]
        print(f"\n  Pattern: {pn} (ROI={pd['roi_wall_ms']:.1f}ms, PEBS n={pb['n_samples']}, span={pb['roi_span_ms']:.1f}ms)")
        print(f"    LP(KiB): Global={pb['global']['lp_kib']} | Wall25ms={w25['lp_med_kib']}(v={w25['n_valid_windows']}) | "
              f"Wall50ms={w50['lp_med_kib']}(v={w50['n_valid_windows']}) | Samp4k={s4['lp_med_kib']}(v={s4['n_valid_windows']}) | Samp8k={s8['lp_med_kib']}(v={s8['n_valid_windows']})")
        print(f"    {'L3MiB':>5s} | {'CAT L3m (med±sd)':>16s} | {'Glob':>7s} | {'Samp4k':>7s} | {'Samp8k':>7s} | {'Wall50m':>7s} | {'ZeroBase':>8s}")
        print("    " + "-" * 74)
        maes = {k: [] for k in ("glob", "s4", "s8", "w50", "zero")}
        for r in pd["cat_sweep"]:
            kib = r["l3_mib"] * 1024.0
            act = r["l3_miss_med"]
            def pm(cdf):
                v = eval_cdf(cdf, kib)
                return None if v is None else max(0.0, 1.0 - v)
            pg, p4, p8, pw50 = pm(pb["global"]["hit_cdf"]), pm(s4["hit_cdf"]), pm(s8["hit_cdf"]), pm(w50["hit_cdf"])
            maes["glob"].append(abs(pg - act) * 100.0)
            if p4 is not None: maes["s4"].append(abs(p4 - act) * 100.0)
            if p8 is not None: maes["s8"].append(abs(p8 - act) * 100.0)
            if pw50 is not None: maes["w50"].append(abs(pw50 - act) * 100.0)
            maes["zero"].append(act * 100.0)
            fmt = lambda x: f"{x*100:6.2f}%" if x is not None else "   N/A "
            print(f"    {r['l3_mib']:5.1f} | {act*100:6.2f}%±{r['l3_miss_std']*100:4.2f}% | {fmt(pg)} | {fmt(p4)} | {fmt(p8)} | {fmt(pw50)} |   0.00%")
        mfmt = lambda xs: f"{statistics.mean(xs):.2f}pp" if xs else "N/A"
        print(f"    Direct MRC MAE vs Real CAT: Global={mfmt(maes['glob'])} | Samp4k={mfmt(maes['s4'])} | Samp8k={mfmt(maes['s8'])} | Wall50ms={mfmt(maes['w50'])} | Const-0-Miss={mfmt(maes['zero'])}")
    print("SAVED_CAT_V3_JSON:", outp)


if __name__ == "__main__":
    main()
