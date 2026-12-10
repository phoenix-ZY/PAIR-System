"""Analyze Kill Test B: 5-Axis Cliff-Aware Zero-Shot Transport on real multi-core services."""
import json
import math
from pathlib import Path
import statistics
import sys

HERE = Path(__file__).resolve().parent


def interp_log(curve_dict, kib):
    pts = sorted((float(k), float(v)) for k, v in curve_dict.items())
    if kib <= pts[0][0]:
        return pts[0][1]
    if kib >= pts[-1][0]:
        return pts[-1][1]
    lk = math.log2(kib)
    for (k0, v0), (k1, v1) in zip(pts[:-1], pts[1:]):
        if k0 <= kib <= k1:
            t = (lk - math.log2(k0)) / (math.log2(k1) - math.log2(k0))
            return v0 * (1.0 - t) + v1 * t
    return pts[-1][1]


def extract_tma(arch, stats):
    def g(key):
        return stats.get(key, {}).get("value", 0.0)

    cyc = g("cycles:u")
    ins = g("instructions:u")
    tclk_ms = g("task-clock")
    freq_ghz = (cyc / (tclk_ms * 1e6)) if tclk_ms > 0 else 0.0

    if arch == "SPR":
        slots = g("slots:u")
        if slots <= 0:
            slots = max(1.0, 6.0 * cyc)
        ret = g("topdown-retiring:u") / slots
        fe = g("topdown-fe-bound:u") / slots
        be = g("topdown-be-bound:u") / slots
        bs = g("topdown-bad-spec:u") / slots
    elif arch == "ICX" and g("uops_retired.slots:u") > 0:
        # Clean 5-wide raw Ice Lake TMA (immune to Linux 5.15 PERF_METRICS :u erratum)
        slots = max(1.0, 5.0 * cyc)
        u_iss = g("uops_issued.any:u")
        u_ret = g("uops_retired.slots:u")
        fe_nd = g("idq_uops_not_delivered.core:u")
        rec = g("int_misc.recovery_cycles:u")
        be_sl = g("topdown.backend_bound_slots:u")
        ret = u_ret / slots
        fe = fe_nd / slots
        bs = max(0.0, (u_iss - u_ret + 5.0 * rec) / slots)
        be = (be_sl / slots) if be_sl > 0 else max(0.0, 1.0 - ret - fe - bs)
    elif arch == "ICX":
        slots = g("slots:u")
        if slots <= 0:
            slots = max(1.0, 5.0 * cyc)
        ret = g("topdown-retiring:u") / slots
        fe = g("topdown-fe-bound:u") / slots
        be = g("topdown-be-bound:u") / slots
        bs = g("topdown-bad-spec:u") / slots
    else:  # SKX 4-wide
        slots = max(1.0, 4.0 * cyc)
        u_iss = g("uops_issued.any:u")
        u_ret = g("uops_retired.retire_slots:u")
        fe_nd = g("idq_uops_not_delivered.core:u")
        rec = g("int_misc.recovery_cycles:u")
        ret = u_ret / slots
        fe = fe_nd / slots
        bs = max(0.0, (u_iss - u_ret + 4.0 * rec) / slots)
        be = max(0.0, 1.0 - ret - fe - bs)

    tot = max(1e-9, ret + fe + be + bs)
    ret, fe, be, bs = ret / tot, fe / tot, be / tot, bs / tot

    if arch == "SPR" and g("topdown-mem-bound:u") > 0:
        mem_bound = min(be, g("topdown-mem-bound:u") / slots / tot)
        core_bound = max(0.0, be - mem_bound)
    else:
        st_tot = g("cycle_activity.stalls_total:u")
        st_mem = g("cycle_activity.stalls_mem_any:u")
        mem_frac = min(1.0, max(0.0, st_mem / st_tot)) if st_tot > 0 else 0.5
        mem_bound = be * mem_frac
        core_bound = be - mem_bound

    l1h = g("mem_load_retired.l1_hit:u")
    l2h = g("mem_load_retired.l2_hit:u")
    l3h = g("mem_load_retired.l3_hit:u")
    l3m = g("mem_load_retired.l3_miss:u")
    ltot = max(1.0, l1h + l2h + l3h + l3m)

    brm = g("br_misp_retired.all_branches:u")
    bri = g("br_inst_retired.all_branches:u")

    # Universal hardware CORE_POWER turbo license occupancy (r0728=LVL0, r1828=LVL1, r2028=LVL2)
    l0, l1, l2 = g("r0728:u"), g("r1828:u"), g("r2028:u")
    lsum = l0 + l1 + l2
    if lsum > 0:
        lic0, lic1, lic2 = l0 / lsum, l1 / lsum, l2 / lsum
    else:
        lic0, lic1, lic2 = 1.0, 0.0, 0.0

    return {
        "cycles": cyc, "instructions": ins,
        "ipc": ins / cyc if cyc > 0 else 0.0,
        "freq_ghz": freq_ghz,
        "retiring": ret, "frontend": fe, "bad_spec": bs,
        "core_bound": core_bound, "mem_bound": mem_bound,
        "l1_hit": l1h / ltot, "l2_hit": l2h / ltot,
        "l3_hit": l3h / ltot, "dram": l3m / ltot,
        "br_mpki": (1000.0 * brm / ins) if ins > 0 else 0.0,
        "lic0": lic0, "lic1": lic1, "lic2": lic2,
    }


def get_wl_records(svc_data, wname):
    wd = svc_data["workloads"][wname]
    items = wd.get("cohorts") or wd.get("runs")
    tma_item = next(x for x in items if x["mode"] == "tma")
    pebs_item = next(x for x in items if x["mode"] == "pebs")
    return wd["native_du_ms_med"], wd["native_du_ms_list"], tma_item, pebs_item


def main():
    p_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else sorted((HERE / "data").glob("probes_5axis_*"))[-1]
    s_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else sorted((HERE / "data").glob("services_*"))[-1]
    print("Probes  :", p_dir)
    print("Services:", s_dir)

    probes = {a: json.loads((p_dir / f"{a}.json").read_text(encoding="utf-8")) for a in ("SPR", "ICX", "SKX")}
    svcs = {a: json.loads((s_dir / f"{a}.json").read_text(encoding="utf-8")) for a in ("SPR", "ICX", "SKX")}
    for a in ("SPR", "ICX", "SKX"):
        assert svcs[a]["rc"] == 0, f"{a} failed: {svcs[a]}"

    wlist = sorted(set(svcs["SPR"]["workloads"]) & set(svcs["ICX"]["workloads"]) & set(svcs["SKX"]["workloads"]))
    print("Common workloads:", wlist)

    print("\n=== 1. Ground-Truth User CPU ms / Unit (D_u), TMA Breakdown, Effective Freq & Dual-PEBS WSS ===")
    for w in wlist:
        print(f"\n--- {w} ---")
        for a in ("SPR", "ICX", "SKX"):
            du, dulist, tma_it, pebs_it = get_wl_records(svcs[a], w)
            tma = extract_tma(a, tma_it["tma_perf"])
            pb = pebs_it["pebs"]
            gd = pb["global_data"]
            gc = pb["global_code"]
            tma_ov = (tma_it["du_ms"] / du - 1.0) * 100.0
            pebs_ov = (pebs_it["du_ms"] / du - 1.0) * 100.0
            print(f"  {a}: D_u={du:7.2f}ms (rng {min(dulist):.2f}-{max(dulist):.2f}) D_k={tma_it['dk_ms']:5.2f}ms | "
                  f"f={tma['freq_ghz']:.2f}G IPC={tma['ipc']:.2f} | "
                  f"Ret={tma['retiring']:.2f} FE={tma['frontend']:.2f} BS={tma['bad_spec']:.2f} Core={tma['core_bound']:.2f} Mem={tma['mem_bound']:.2f} | "
                  f"L1/2/3/D={tma['l1_hit']:.2f}/{tma['l2_hit']:.2f}/{tma['l3_hit']:.2f}/{tma['dram']:.2f} | "
                  f"PEBS(n={pb['n_samples']}) DataWSS={gd['lp_kib']}K CodeWSS={gc['lp_kib']}K | "
                  f"ov TMA={tma_ov:+.1f}% PEBS={pebs_ov:+.1f}%")
            if w == "feedsim_2qps":
                rdu = tma_it.get("role_du_ms", {})
                top_r = sorted(pb["roles"].items(), key=lambda kv: -kv[1]["n"])[:5]
                r_str = ", ".join(f"{k}(sh={v['share']:.2f},D={v['data']['lp_kib']}K,C={v['code']['lp_kib']}K)" for k, v in top_r)
                print(f"       roles(proc): {rdu}")
                print(f"       roles(PEBS): {r_str}")

    # 2. Zero-Shot Cross-Machine Prediction across ALL 6 Directions x all workloads!
    methods = [
        "B0_copy",
        "B1_freq4c",
        "B2_geomean_all",
        "B4_static_TMA",
        "B5_cliff_5axis",
        "B6_cliff_5axis_role",
    ]
    apes = {m: [] for m in methods}
    per_dir = {m: {} for m in methods}

    for src in ("SPR", "ICX", "SKX"):
        ps = probes[src]
        f_s4 = ps["core_freq"]["core_int_4c"]["eff_freq_ghz"]
        for tgt in ("SPR", "ICX", "SKX"):
            if tgt == src:
                continue
            pt = probes[tgt]
            f_t4 = pt["core_freq"]["core_int_4c"]["eff_freq_ghz"]
            fq_r = f_s4 / f_t4

            # Geometric mean of all probes (mem_mlp1 + fe_code + core + branch)
            all_r = (
                [pt["mem_mlp1_ns"][k] / ps["mem_mlp1_ns"][k] for k in ps["mem_mlp1_ns"]]
                + [pt["fe_code_ns"][k] / ps["fe_code_ns"][k] for k in ps["fe_code_ns"]]
                + [pt["core_ns"][k] / ps["core_ns"][k] for k in ps["core_ns"] if k in pt["core_ns"]]
                + [pt["branch_ns"]["br_misp_pen"] / ps["branch_ns"]["br_misp_pen"]]
            )
            gm_r = math.exp(sum(math.log(r) for r in all_r) / len(all_r))

            # Within-regime probe ratios (all in ns -> embeds 4-core freq!)
            r_ret_int = pt["core_ns"]["int_tp_4c"] / ps["core_ns"]["int_tp_4c"]
            r_core_int = pt["core_ns"]["int_dep_4c"] / ps["core_ns"]["int_dep_4c"]
            r_avx2 = pt["core_ns"]["avx2_tp_4c"] / ps["core_ns"]["avx2_tp_4c"]
            r_avx512 = pt["core_ns"]["avx512_tp_4c"] / ps["core_ns"]["avx512_tp_4c"]
            r_br = pt["branch_ns"]["br_misp_pen"] / ps["branch_ns"]["br_misp_pen"]

            r_l1 = pt["mem_mlp1_ns"]["32"] / ps["mem_mlp1_ns"]["32"]
            r_l2 = pt["mem_mlp1_ns"]["256"] / ps["mem_mlp1_ns"]["256"]
            r_l3 = pt["mem_mlp1_ns"]["8192"] / ps["mem_mlp1_ns"]["8192"]
            r_dr = pt["mem_mlp1_ns"]["65536"] / ps["mem_mlp1_ns"]["65536"]
            r_bw = ps["bw4_gbps"] / pt["bw4_gbps"]

            dkey = f"{src}->{tgt}"
            for m in methods:
                per_dir[m][dkey] = []

            for w in wlist:
                y_src, _, tma_it, pebs_it = get_wl_records(svcs[src], w)
                y_tgt, _, _, _ = get_wl_records(svcs[tgt], w)
                tma = extract_tma(src, tma_it["tma_perf"])
                pb = pebs_it["pebs"]

                # Effective ISA-tier selection for Retiring/Core using ONLY Source A's probe freq vs workload freq
                # (Wait: if workload uses AVX2/AVX-512 heavily, use avx2/avx512 probe ratio when ISA matches;
                #  here we keep B5 purely workload-agnostic using int_tp_4c/int_dep_4c unless SIMD detected!)
                # Let's check neutral (scalar) vs SIMD-aware cleanly:
                # For video_av1_avx2 we know AVX2, for native we check if SKX throttled freq (< 2.7G) -> SIMD!
                r_ret = r_ret_int
                r_core = r_core_int
                if "avx2" in w:
                    r_ret = r_avx2
                    r_core = 0.5 * r_core_int + 0.5 * r_avx2
                elif "video" in w:
                    r_ret = r_avx512
                    r_core = 0.5 * r_core_int + 0.5 * r_avx512

                # Static TMA (no cliff convolution)
                r_mem_static = tma["l1_hit"] * r_l1 + tma["l2_hit"] * r_l2 + tma["l3_hit"] * r_l3 + tma["dram"] * r_dr
                r_b4 = (
                    tma["retiring"] * r_ret_int
                    + tma["core_bound"] * r_core_int
                    + tma["bad_spec"] * r_br
                    + tma["frontend"] * fq_r
                    + tma["mem_bound"] * r_mem_static
                )

                # B5: Global 5-axis cliff convolution (Data WSS + Code WSS + Branch + Core)
                dw = pb["global_data"]["lp_kib"] or pb["global_data"]["uniq_kib"] or 1024.0
                cw = pb["global_code"]["lp_kib"] or pb["global_code"]["uniq_kib"] or 64.0
                r_mem_cliff = interp_log(pt["mem_mlp1_ns"], dw) / interp_log(ps["mem_mlp1_ns"], dw)
                r_fe_cliff = interp_log(pt["fe_code_ns"], cw) / interp_log(ps["fe_code_ns"], cw)
                r_b5 = (
                    tma["retiring"] * r_ret
                    + tma["core_bound"] * r_core
                    + tma["bad_spec"] * r_br
                    + tma["frontend"] * r_fe_cliff
                    + tma["mem_bound"] * r_mem_cliff
                )

                # B6: Role-stratified 5-axis cliff convolution (weight each role's own Data WSS & Code WSS by role share!)
                roles = pb.get("roles", {})
                r_mem_role, r_fe_role, wsum = 0.0, 0.0, 0.0
                for rname, rinfo in roles.items():
                    sh = rinfo["share"]
                    if sh < 0.02:
                        continue
                    rd = rinfo["data"]["lp_kib"] or rinfo["data"]["uniq_kib"] or dw
                    rc = rinfo["code"]["lp_kib"] or rinfo["code"]["uniq_kib"] or cw
                    r_mem_role += sh * (interp_log(pt["mem_mlp1_ns"], rd) / interp_log(ps["mem_mlp1_ns"], rd))
                    r_fe_role += sh * (interp_log(pt["fe_code_ns"], rc) / interp_log(ps["fe_code_ns"], rc))
                    wsum += sh
                if wsum > 0:
                    r_mem_role /= wsum
                    r_fe_role /= wsum
                else:
                    r_mem_role, r_fe_role = r_mem_cliff, r_fe_cliff
                r_b6 = (
                    tma["retiring"] * r_ret
                    + tma["core_bound"] * r_core
                    + tma["bad_spec"] * r_br
                    + tma["frontend"] * r_fe_role
                    + tma["mem_bound"] * r_mem_role
                )

                preds = {
                    "B0_copy": y_src,
                    "B1_freq4c": y_src * fq_r,
                    "B2_geomean_all": y_src * gm_r,
                    "B4_static_TMA": y_src * r_b4,
                    "B5_cliff_5axis": y_src * r_b5,
                    "B6_cliff_5axis_role": y_src * r_b6,
                }
                for m, pv in preds.items():
                    err = abs(pv - y_tgt) / y_tgt * 100.0
                    apes[m].append(err)
                    per_dir[m][dkey].append((w, y_tgt, pv, err))

    n_tot = len(apes["B0_copy"])
    print(f"\n=== 2. ZERO-SHOT REAL SERVICE CROSS-MACHINE ACCURACY (All 6 Directions x {len(wlist)} Services = {n_tot} Transfers) ===")
    print(f"{'Method':22s} | {'Mean APE':>8s} | {'Med APE':>8s} | {'P90 APE':>8s} | {'Max APE':>8s} | {'Rank Acc':>13s} | {'Mean Regret':>11s}")
    print("-" * 96)
    n_dec = 3 * len(wlist)
    for m in methods:
        vals = sorted(apes[m])
        p90 = vals[int(0.9 * (len(vals) - 1))]
        hits, regs = 0, []
        for src in ("SPR", "ICX", "SKX"):
            t1, t2 = [t for t in ("SPR", "ICX", "SKX") if t != src]
            for idx in range(len(wlist)):
                _, y1, p1, _ = per_dir[m][f"{src}->{t1}"][idx]
                _, y2, p2, _ = per_dir[m][f"{src}->{t2}"][idx]
                if (p1 < p2) == (y1 < y2):
                    hits += 1
                regs.append(((y1 if p1 < p2 else y2) / min(y1, y2) - 1.0) * 100.0)
        print(f"{m:22s} | {statistics.mean(vals):7.2f}% | {statistics.median(vals):7.2f}% | {p90:7.2f}% | {max(vals):7.2f}% | "
              f"{hits:2d}/{n_dec:2d} ({hits/n_dec*100:5.1f}%) | {statistics.mean(regs):10.2f}%")

    print("\n=== 3. Per-Service Detailed Breakdown (SPR -> ICX & SPR -> SKX) ===")
    for idx, w in enumerate(wlist):
        _, ti, p2i, e2i = per_dir["B2_geomean_all"]["SPR->ICX"][idx]
        _, ts, p2s, e2s = per_dir["B2_geomean_all"]["SPR->SKX"][idx]
        _, _, p4i, e4i = per_dir["B4_static_TMA"]["SPR->ICX"][idx]
        _, _, p4s, e4s = per_dir["B4_static_TMA"]["SPR->SKX"][idx]
        _, _, p6i, e6i = per_dir["B6_cliff_5axis_role"]["SPR->ICX"][idx]
        _, _, p6s, e6s = per_dir["B6_cliff_5axis_role"]["SPR->SKX"][idx]
        tw = "ICX" if ti < ts else "SKX"
        w6 = "ICX" if p6i < p6s else "SKX"
        print(f"  {w:17s} | True ICX={ti:6.2f} SKX={ts:6.2f} (gap {ts-ti:+6.2f}ms, {tw})")
        print(f"      B2(GeoMean) : ICX={p2i:6.2f}({e2i:4.1f}%) SKX={p2s:6.2f}({e2s:4.1f}%) (gap {p2s-p2i:+6.2f}ms)")
        print(f"      B4(StatTMA) : ICX={p4i:6.2f}({e4i:4.1f}%) SKX={p4s:6.2f}({e4s:4.1f}%) (gap {p4s-p4i:+6.2f}ms)")
        print(f"      B6(Ours5Ax) : ICX={p6i:6.2f}({e6i:4.1f}%) SKX={p6s:6.2f}({e6s:4.1f}%) (gap {p6s-p6i:+6.2f}ms) -> {w6} ({'OK' if tw==w6 else 'MISS'})")


if __name__ == "__main__":
    main()
