"""Analyze Kill Test B v2: Skew-Aware MRC 5-Axis Cliff Convolution + Superscalar Width + Duty-Cycle Freq."""
import json
import math
from pathlib import Path
import statistics
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import analyze_killtest_b as B


def probe_cycles_curve(curve_ns, eff_freq_ghz):
    return {k: v * eff_freq_ghz for k, v in curve_ns.items()}


def convolve_skew_mrc(hit_cdf, probe_curve, excess_over_min=False):
    """Exact Skew-Aware MRC Convolution:
    Given cumulative hit probability Hit(C_k) at sorted capacities C_1 < ... < C_K,
    compute expected latency E[L] = sum_k (Hit(C_k) - Hit(C_{k-1})) * L(C_k) + (1 - Hit(C_K)) * L(C_K).
    """
    pts = sorted((float(k), float(v)) for k, v in probe_curve.items())
    if not hit_cdf:
        return pts[len(pts) // 2][1]
    base_l = pts[0][1] if excess_over_min else 0.0
    prev_h = 0.0
    exp_l = 0.0
    for kib, lat in pts:
        h = hit_cdf.get(str(int(kib)), prev_h)
        dp = max(0.0, h - prev_h)
        exp_l += dp * max(0.0, lat - base_l)
        prev_h = max(prev_h, h)
    # Tail mass beyond largest grid point
    if prev_h < 1.0:
        exp_l += (1.0 - prev_h) * max(0.0, pts[-1][1] - base_l)
    return max(exp_l, 1e-6)


def predict_target_freq(src_probe, tgt_probe, wl_active_frac):
    """Predict Target B effective frequency using 4-core duty-cycle interpolation (zero target workload runs!)."""
    f25_t = tgt_probe["core_freq"]["freq_duty25"]["eff_freq_ghz"]
    f100_t = tgt_probe["core_freq"]["core_int_4c"]["eff_freq_ghz"]
    # Map workload active core utilization (0..1) smoothly between duty25 (0.25) and full (1.0)
    lam = min(1.0, max(0.0, (wl_active_frac - 0.25) / 0.75))
    return (1.0 - lam) * f25_t + lam * f100_t


def main():
    p_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else sorted((HERE / "data").glob("probes_5axis_*"))[-1]
    s_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else sorted((HERE / "data").glob("services_*"))[-1]
    print("Probes  :", p_dir)
    print("Services:", s_dir)

    probes = {a: json.loads((p_dir / f"{a}.json").read_text(encoding="utf-8")) for a in ("SPR", "ICX", "SKX")}
    svcs = {a: json.loads((s_dir / f"{a}.json").read_text(encoding="utf-8")) for a in ("SPR", "ICX", "SKX")}
    for a in ("SPR", "ICX", "SKX"):
        assert probes[a]["rc"] == 0 and svcs[a]["rc"] == 0

    print("\n=== 1. Upgraded Probes: Superscalar Mix-Width & Duty-Cycle Effective Frequency ===")
    for a in ("SPR", "ICX", "SKX"):
        p = probes[a]
        fw = p["core_freq"]["core_width_4c"]["eff_freq_ghz"]
        mw_ns = p["core_ns"]["mix_width_4c"]
        mw_cyc = mw_ns * fw
        f25 = p["core_freq"]["freq_duty25"]["eff_freq_ghz"]
        f4c = p["core_freq"]["core_int_4c"]["eff_freq_ghz"]
        favx2 = p["core_freq"]["core_avx2_4c"]["eff_freq_ghz"]
        favx5 = p["core_freq"]["core_avx512_4c"]["eff_freq_ghz"]
        print(f"  {a}: mix_width_4c = {mw_ns:.4f} ns ({mw_cyc:.2f} cyc @ {fw:.2f}G) | "
              f"freq: duty25={f25:.2f}G, int4c={f4c:.2f}G, avx2={favx2:.2f}G, avx512={favx5:.2f}G")

    wlist = sorted(set(svcs["SPR"]["workloads"]) & set(svcs["ICX"]["workloads"]) & set(svcs["SKX"]["workloads"]))

    print("\n=== 2. Real Service Skew-Aware MRC Summary (True Data & Code Footprints!) ===")
    for w in wlist:
        print(f"--- {w} ---")
        for a in ("SPR", "ICX", "SKX"):
            du, _, tma_it, pb_it = B.get_wl_records(svcs[a], w)
            tma = B.extract_tma(a, tma_it["tma_perf"])
            units = tma_it.get("completed") or tma_it.get("units")
            user_s = (tma_it["du_ms"] * units) / 1000.0
            true_ghz = tma["cycles"] / (user_s * 1e9) if user_s > 0 else 0
            act_frac = min(1.0, user_s / max(tma_it["wall_s"] * 4.0, 1e-6))
            gd = pb_it["pebs"]["global_data"]
            gc = pb_it["pebs"]["global_code"]
            dh = gd["hit_cdf"]
            ch = gc["hit_cdf"]
            print(f"  {a}: D_u={du:6.2f}ms cyc/u={tma['cycles']/units/1e6:6.1f}M IPC={tma['ipc']:.2f} f={true_ghz:.2f}G (act={act_frac:.2f}) | "
                  f"DataHit(32/48/256/1M/16M)={dh.get('32',0):.2f}/{dh.get('48',0):.2f}/{dh.get('256',0):.2f}/{dh.get('1024',0):.2f}/{dh.get('16384',0):.2f} | "
                  f"CodeHit(16/32/128/512)={ch.get('16',0):.2f}/{ch.get('32',0):.2f}/{ch.get('128',0):.2f}/{ch.get('512',0):.2f} | "
                  f"PEBS ov={(pb_it['du_ms']/du-1)*100:+.1f}%")

    # Evaluate BOTH targets: (A) Pure Microarchitectural Cycles/Unit, (B) End-to-End User CPU ms/Unit (D_u)
    for target_kind in ("cycles_per_unit", "du_ms_per_unit"):
        methods = [
            "B0_copy",
            "B2_geomean",
            "B4_static_TMA",
            "B5_skewMRC_full",
            "B6_skewMRC_stall",
            "B7_skewMRC_role",
        ]
        apes = {m: [] for m in methods}
        per_dir = {m: {} for m in methods}

        for src in ("SPR", "ICX", "SKX"):
            ps = probes[src]
            fs_1c = ps["core_freq"]["core_int_1c"]["eff_freq_ghz"]
            fs_fe = ps["fe_perf"]["eff_freq_ghz"]
            fs_w = ps["core_freq"]["core_width_4c"]["eff_freq_ghz"]
            fs_4c = ps["core_freq"]["core_int_4c"]["eff_freq_ghz"]
            ps_mem_c = probe_cycles_curve(ps["mem_mlp1_ns"], fs_1c)
            ps_fe_c = probe_cycles_curve(ps["fe_code_ns"], fs_fe)
            ps_br_c = ps["branch_ns"]["br_misp_pen"] * fs_1c
            ps_core_c = ps["core_ns"]["int_dep_1c"] * fs_1c
            ps_ret_c = ps["core_ns"]["mix_width_4c"] * fs_w

            for tgt in ("SPR", "ICX", "SKX"):
                if tgt == src:
                    continue
                pt = probes[tgt]
                ft_1c = pt["core_freq"]["core_int_1c"]["eff_freq_ghz"]
                ft_fe = pt["fe_perf"]["eff_freq_ghz"]
                ft_w = pt["core_freq"]["core_width_4c"]["eff_freq_ghz"]
                ft_4c = pt["core_freq"]["core_int_4c"]["eff_freq_ghz"]
                pt_mem_c = probe_cycles_curve(pt["mem_mlp1_ns"], ft_1c)
                pt_fe_c = probe_cycles_curve(pt["fe_code_ns"], ft_fe)
                pt_br_c = pt["branch_ns"]["br_misp_pen"] * ft_1c
                pt_core_c = pt["core_ns"]["int_dep_1c"] * ft_1c
                pt_ret_c = pt["core_ns"]["mix_width_4c"] * ft_w

                all_rc = [pt_mem_c[k] / ps_mem_c[k] for k in ps_mem_c] + [pt_fe_c[k] / ps_fe_c[k] for k in ps_fe_c] + [pt_ret_c / ps_ret_c]
                gm_rc = math.exp(sum(math.log(r) for r in all_rc) / len(all_rc))

                r_ret_c = pt_ret_c / ps_ret_c
                r_core_c = pt_core_c / ps_core_c
                r_br_c = pt_br_c / ps_br_c
                r_l1 = pt_mem_c["32"] / ps_mem_c["32"]
                r_l2 = pt_mem_c["256"] / ps_mem_c["256"]
                r_l3 = pt_mem_c["8192"] / ps_mem_c["8192"]
                r_dr = pt_mem_c["65536"] / ps_mem_c["65536"]

                dkey = f"{src}->{tgt}"
                for m in methods:
                    per_dir[m][dkey] = []

                for w in wlist:
                    du_s, _, tma_s, pb_s = B.get_wl_records(svcs[src], w)
                    du_t, _, tma_t, _ = B.get_wl_records(svcs[tgt], w)
                    u_s = tma_s.get("completed") or tma_s.get("units")
                    u_t = tma_t.get("completed") or tma_t.get("units")
                    tma = B.extract_tma(src, tma_s["tma_perf"])
                    pb = pb_s["pebs"]

                    user_s_src = (tma_s["du_ms"] * u_s) / 1000.0
                    true_f_src = tma["cycles"] / (user_s_src * 1e9)
                    act_frac_src = min(1.0, user_s_src / max(tma_s["wall_s"] * 4.0, 1e-6))

                    if target_kind == "cycles_per_unit":
                        y_src = tma["cycles"] / u_s
                        y_tgt = tma_t["tma_perf"]["cycles:u"]["value"] / u_t
                        freq_factor = 1.0
                    else:
                        y_src = du_s
                        y_tgt = du_t
                        # Duty-cycle matched effective frequency ratio (using measured f_src and probe-predicted f_tgt!)
                        f_tgt_hat = predict_target_freq(ps, pt, act_frac_src)
                        # If SIMD workload, cap target freq at avx2/avx512 4c probe freq!
                        if "avx2" in w:
                            f_tgt_hat = min(f_tgt_hat, pt["core_freq"]["core_avx2_4c"]["eff_freq_ghz"])
                        elif "video" in w:
                            f_tgt_hat = min(f_tgt_hat, pt["core_freq"]["core_avx512_4c"]["eff_freq_ghz"])
                        freq_factor = true_f_src / max(f_tgt_hat, 0.5)

                    # Static TMA (cycles)
                    r_mem_st = tma["l1_hit"] * r_l1 + tma["l2_hit"] * r_l2 + tma["l3_hit"] * r_l3 + tma["dram"] * r_dr
                    r_b4_c = tma["retiring"] * r_ret_c + tma["core_bound"] * r_core_c + tma["bad_spec"] * r_br_c + tma["frontend"] * 1.0 + tma["mem_bound"] * r_mem_st

                    # Skew-Aware MRC Convolution (Full latency vs Stall-excess latency)
                    dh = pb["global_data"]["hit_cdf"]
                    ch = pb["global_code"]["hit_cdf"]
                    r_mem_full = convolve_skew_mrc(dh, pt_mem_c, False) / convolve_skew_mrc(dh, ps_mem_c, False)
                    r_mem_stall = convolve_skew_mrc(dh, pt_mem_c, True) / convolve_skew_mrc(dh, ps_mem_c, True)
                    r_fe_full = convolve_skew_mrc(ch, pt_fe_c, False) / convolve_skew_mrc(ch, ps_fe_c, False)
                    r_fe_stall = convolve_skew_mrc(ch, pt_fe_c, True) / convolve_skew_mrc(ch, ps_fe_c, True)

                    r_b5_c = tma["retiring"] * r_ret_c + tma["core_bound"] * r_core_c + tma["bad_spec"] * r_br_c + tma["frontend"] * r_fe_full + tma["mem_bound"] * r_mem_full
                    r_b6_c = tma["retiring"] * r_ret_c + tma["core_bound"] * r_core_c + tma["bad_spec"] * r_br_c + tma["frontend"] * r_fe_stall + tma["mem_bound"] * r_mem_stall

                    # Role-stratified Skew-Aware MRC
                    rmr, rfr, wsum = 0.0, 0.0, 0.0
                    for rn, ri in pb.get("roles", {}).items():
                        sh = ri["share"]
                        if sh < 0.02:
                            continue
                        rdh, rch = ri["data"]["hit_cdf"], ri["code"]["hit_cdf"]
                        rmr += sh * (convolve_skew_mrc(rdh, pt_mem_c, False) / convolve_skew_mrc(rdh, ps_mem_c, False))
                        rfr += sh * (convolve_skew_mrc(rch, pt_fe_c, False) / convolve_skew_mrc(rch, ps_fe_c, False))
                        wsum += sh
                    if wsum > 0:
                        rmr /= wsum; rfr /= wsum
                    else:
                        rmr, rfr = r_mem_full, r_fe_full
                    r_b7_c = tma["retiring"] * r_ret_c + tma["core_bound"] * r_core_c + tma["bad_spec"] * r_br_c + tma["frontend"] * rfr + tma["mem_bound"] * rmr

                    preds = {
                        "B0_copy": y_src,
                        "B2_geomean": y_src * gm_rc * (fs_4c / ft_4c if target_kind == "du_ms_per_unit" else 1.0),
                        "B4_static_TMA": y_src * r_b4_c * freq_factor,
                        "B5_skewMRC_full": y_src * r_b5_c * freq_factor,
                        "B6_skewMRC_stall": y_src * r_b6_c * freq_factor,
                        "B7_skewMRC_role": y_src * r_b7_c * freq_factor,
                    }
                    for m, pv in preds.items():
                        err = abs(pv - y_tgt) / y_tgt * 100.0
                        apes[m].append(err)
                        per_dir[m][dkey].append((w, y_tgt, pv, err))

        print(f"\n=== 3. ZERO-SHOT EVALUATION: {target_kind.upper()} (All 6 Directions x {len(wlist)} Services = {len(apes['B0_copy'])} Transfers) ===")
        print(f"{'Method':20s} | {'Mean APE':>8s} | {'Med APE':>8s} | {'P90 APE':>8s} | {'Max APE':>8s} | {'Rank Acc':>12s} | {'Mean Regret':>11s}")
        print("-" * 92)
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
            print(f"{m:20s} | {statistics.mean(vals):7.2f}% | {statistics.median(vals):7.2f}% | {p90:7.2f}% | {max(vals):7.2f}% | "
                  f"{hits:2d}/{n_dec:2d} ({hits/n_dec*100:5.1f}%) | {statistics.mean(regs):10.2f}%")

        print(f"  --- Detail SPR -> ICX & SKX ({target_kind}, B5_skewMRC_full vs B6_skewMRC_stall) ---")
        scale = 1e-6 if target_kind == "cycles_per_unit" else 1.0
        unit_s = "M" if target_kind == "cycles_per_unit" else "ms"
        for idx, w in enumerate(wlist):
            _, ti, p4i, e4i = per_dir["B4_static_TMA"]["SPR->ICX"][idx]
            _, ts, p4s, e4s = per_dir["B4_static_TMA"]["SPR->SKX"][idx]
            _, _, p5i, e5i = per_dir["B5_skewMRC_full"]["SPR->ICX"][idx]
            _, _, p5s, e5s = per_dir["B5_skewMRC_full"]["SPR->SKX"][idx]
            _, _, p6i, e6i = per_dir["B6_skewMRC_stall"]["SPR->ICX"][idx]
            _, _, p6s, e6s = per_dir["B6_skewMRC_stall"]["SPR->SKX"][idx]
            tw = "ICX" if ti < ts else "SKX"
            w5 = "ICX" if p5i < p5s else "SKX"
            print(f"  {w:17s} | True {ti*scale:6.2f}/{ts*scale:6.2f}{unit_s} ({tw}) | "
                  f"B4 {p4i*scale:6.2f}({e4i:4.1f}%)/{p4s*scale:6.2f}({e4s:4.1f}%) | "
                  f"B5 {p5i*scale:6.2f}({e5i:4.1f}%)/{p5s*scale:6.2f}({e5s:4.1f}%) [{w5}] | "
                  f"B6 {p6i*scale:6.2f}({e6i:4.1f}%)/{p6s*scale:6.2f}({e6s:4.1f}%)")


if __name__ == "__main__":
    main()
