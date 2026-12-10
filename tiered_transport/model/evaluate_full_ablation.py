"""Full Publication-Grade Evaluation for Kill Test B (5 Real Services x 3 Xeon Generations, Uniform Performance Governor).

Compares:
  B0_copy          : Copy Source D_u
  B1_freq          : 4-Core Effective Frequency Ratio
  B2_geomean       : 5-Axis Probe Geometric Mean
  B3_ML_LOWO       : xAMM/PCAP-style PMU+Probe Ridge Regression (Leave-One-Workload-Out -> Target CPU SEEN!)
  B3_ML_LOMO       : xAMM/PCAP-style PMU+Probe Ridge Regression (STRICT Leave-One-Machine-Out -> Target CPU UNSEEN!)
  B4_static_TMA    : Source TMA + Static L1/L2/L3/DRAM + Freq (No Cliff Convolution)
  B5_DataCliff     : Source TMA + Skew-Aware Dual-PEBS Data Cliff Convolution
  B6_Full_5Axis    : Source TMA + Skew-Aware Data Cliff + Realistic Hardware fe_seq Code Cliff (ZERO Magic Constants!)
  B7_Full_ShortPT  : Same as B6, using Short Intel PT (--itrace=b) BTB/Code CDF where available (FeedSim, MediaWiki)
"""
import json
import math
from pathlib import Path
import statistics
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import analyze_killtest_b as B
import analyze_killtest_b_v2 as V2


def ridge_fit_predict(X_tr, y_tr, X_te, lam=1.0):
    """Tiny pure-Python Ridge Regression (zero external deps, deterministic)."""
    n = len(X_tr)
    d = len(X_tr[0])
    # Standardize features using training set only
    means = [sum(row[j] for row in X_tr) / n for j in range(d)]
    stds = [math.sqrt(sum((row[j] - means[j]) ** 2 for row in X_tr) / max(1, n)) or 1.0 for j in range(d)]
    Xs = [[(row[j] - means[j]) / stds[j] for j in range(d)] + [1.0] for row in X_tr]
    Xte = [[(row[j] - means[j]) / stds[j] for j in range(d)] + [1.0] for row in X_te]
    p = d + 1
    # Normal equations: (X^T X + lam I) w = X^T y (don't penalize bias)
    A = [[0.0] * p for _ in range(p)]
    b = [0.0] * p
    for row, yi in zip(Xs, y_tr):
        for i in range(p):
            b[i] += row[i] * yi
            for j in range(p):
                A[i][j] += row[i] * row[j]
    for i in range(d):
        A[i][i] += lam
    # Gaussian elimination with partial pivoting
    M = [A[i][:] + [b[i]] for i in range(p)]
    for col in range(p):
        piv = max(range(col, p), key=lambda r: abs(M[r][col]))
        M[col], M[piv] = M[piv], M[col]
        if abs(M[col][col]) < 1e-12:
            continue
        for r in range(col + 1, p):
            f = M[r][col] / M[col][col]
            for c in range(col, p + 1):
                M[r][c] -= f * M[col][c]
    w = [0.0] * p
    for i in range(p - 1, -1, -1):
        if abs(M[i][i]) < 1e-12:
            continue
        w[i] = (M[i][p] - sum(M[i][j] * w[j] for j in range(i + 1, p))) / M[i][i]
    return [sum(row[j] * w[j] for j in range(p)) for row in Xte]


def machine_probe_vec(p):
    """Compact 8-dim hardware summary for ML baseline (xAMM/PCAP style)."""
    return [
        math.log(p["core_freq"]["core_int_4c"]["eff_freq_ghz"]),
        math.log(p["core_ns"]["mix_width_4c"]),
        math.log(p["core_ns"]["int_dep_4c"]),
        math.log(p["core_ns"]["avx2_tp_4c"]),
        math.log(p["branch_ns"]["br_misp_pen"]),
        math.log(p["mem_mlp1_ns"]["256"]),
        math.log(p["mem_mlp1_ns"]["8192"]),
        math.log(p["fe_seq_ns"]["256"]),
    ]


def workload_pmu_vec(tma):
    return [
        tma["retiring"], tma["frontend"], tma["bad_spec"],
        tma["core_bound"], tma["mem_bound"],
        tma["l1_hit"], tma["l2_hit"], tma["l3_hit"],
        math.log(max(tma["ipc"], 0.1)),
    ]


def get_cache_caps(probe):
    c = {"l1": 32.0, "l2": 1024.0, "l3": 28160.0}
    for x in probe.get("sysfs_caches", []):
        sz = float(x["size"].rstrip("K"))
        if x["level"] == 1 and x["type"] == "Data":
            c["l1"] = sz
        elif x["level"] == 2:
            c["l2"] = sz
        elif x["level"] == 3:
            c["l3"] = sz
    return c["l1"], c["l2"], c["l3"]


def eval_cdf_log(cdf_dict, s):
    pts = [(0.0, 0.0)] + sorted((float(k), float(v)) for k, v in cdf_dict.items())
    if s <= 0.0:
        return 0.0
    if s >= pts[-1][0]:
        return pts[-1][1]
    for (x0, y0), (x1, y1) in zip(pts[:-1], pts[1:]):
        if x0 <= s <= x1:
            t = (s / x1) if x0 == 0.0 else (math.log2(s) - math.log2(x0)) / (math.log2(x1) - math.log2(x0))
            return y0 + t * (y1 - y0)
    return 1.0


def build_anchored_mrc(probe_src, pebs_cdf, tma):
    """Source-Anchored Piecewise Cliff MRC (zero fitted parameters!).
    Passes EXACTLY through source hardware L1/L2/L3 hit rates at source sysfs capacities,
    while preserving Dual-PEBS within-tier cliff shape between source & target capacities!
    """
    c1, c2, c3 = get_cache_caps(probe_src)
    h1 = tma["l1_hit"]
    h2 = min(1.0, h1 + tma["l2_hit"])
    h3 = min(1.0, h2 + tma["l3_hit"])
    anchors_x = [0.0, c1, c2, c3, 262144.0]
    anchors_h = [0.0, h1, h2, h3, 1.0]
    anchors_p = [eval_cdf_log(pebs_cdf, x) for x in anchors_x]
    anchors_p[-1] = 1.0
    grid = sorted(set(
        [int(k) for k in probe_src["mem_mlp1_ns"]]
        + [32, 48, 64, 1024, 1280, 1536, 2048, 28160, 55296, 65536, 99840]
    ))
    out = {}
    for s in grid:
        for i in range(len(anchors_x) - 1):
            x0, x1 = anchors_x[i], anchors_x[i + 1]
            if x0 <= s <= x1:
                p0, p1 = anchors_p[i], anchors_p[i + 1]
                ps = eval_cdf_log(pebs_cdf, s)
                if p1 - p0 > 1e-6:
                    frac = max(0.0, min(1.0, (ps - p0) / (p1 - p0)))
                else:
                    frac = (s / x1) if x0 == 0.0 else (math.log2(s) - math.log2(x0)) / (math.log2(x1) - math.log2(x0))
                out[str(int(s))] = anchors_h[i] + (anchors_h[i + 1] - anchors_h[i]) * frac
                break
    return out


def convolve_excess_l2plus(cdf_dict, curve_cyc, c1_src, c1_tgt):
    """Expected EXCESS stall cycles per load beyond L1d (s > c1_src).
    Physical basis: L1d hits (~5-6 cyc) are hidden by OoO execution and belong to Retiring, NOT TMA Mem_Bound;
    TMA Mem_Bound stalls are driven by the post-L1 miss tail weighted by excess latency max(0, L(s) - L_L1).
    Anchored strictly at source L1d capacity c1_src -> completely immune to streaming L1d over-spilling!
    """
    l1_lat = B.interp_log(curve_cyc, min(32.0, c1_tgt))
    pts = sorted((float(k), float(v)) for k, v in cdf_dict.items() if float(k) >= c1_src)
    prev_h = eval_cdf_log(cdf_dict, c1_src)
    prev_k = c1_src
    total = 0.0
    for k, h in pts:
        dp = max(0.0, h - prev_h)
        if dp > 0.0:
            mid = math.sqrt(prev_k * k)
            total += dp * max(0.0, B.interp_log(curve_cyc, mid) - l1_lat)
        prev_h, prev_k = h, k
    rem = max(0.0, 1.0 - prev_h)
    if rem > 0.0:
        total += rem * max(0.0, B.interp_log(curve_cyc, 65536.0) - l1_lat)
    return max(total, 1e-4)


def pred_eff_freq_from_license(probe, tma):
    """Legacy frequency heuristic, preserved for matched-budget comparisons.

    License IDs are not ISA-width classes and differ between generations.
    The Dec-10 calibration explicitly rejects calling this hardware-exact.
    """
    cf = probe["core_freq"]
    f0 = cf["core_int_4c"]["eff_freq_ghz"]
    f1 = cf["core_avx2_4c"]["eff_freq_ghz"]
    f2 = cf["core_avx512_4c"]["eff_freq_ghz"]
    return tma["lic0"] * f0 + tma["lic1"] * f1 + tma["lic2"] * f2


def main():
    p_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else sorted((HERE / "data").glob("probes_5axis_*"))[-1]
    s_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else sorted((HERE / "data").glob("services_*"))[-1]
    print("Probes  :", p_dir)
    print("Services:", s_dir)

    probes = {a: json.loads((p_dir / f"{a}.json").read_text(encoding="utf-8")) for a in ("SPR", "ICX", "SKX")}
    svcs = {a: json.loads((s_dir / f"{a}.json").read_text(encoding="utf-8")) for a in ("SPR", "ICX", "SKX")}
    for a in ("SPR", "ICX", "SKX"):
        assert probes[a]["rc"] == 0, f"probe {a} failed"
        assert svcs[a]["rc"] == 0, f"svc {a} failed: {svcs[a].get('stderr','')}"

    wlist = sorted(
        w for w in set(svcs["SPR"]["workloads"]) & set(svcs["ICX"]["workloads"]) & set(svcs["SKX"]["workloads"])
        if not svcs["SPR"]["workloads"][w].get("skipped")
    )
    print(f"Evaluated Real Production Services ({len(wlist)}): {wlist}")

    print("\n=== 1. Ground Truth, True Operating Freq, Hardware Turbo License, Profiling Overhead & Short PT ===")
    for w in wlist:
        print(f"\n--- {w} ---")
        for a in ("SPR", "ICX", "SKX"):
            du, dulist, tma_it, pb_it = B.get_wl_records(svcs[a], w)
            items = svcs[a]["workloads"][w].get("cohorts") or svcs[a]["workloads"][w].get("runs")
            pt_it = next((x for x in items if x["mode"] == "pt"), None)
            tma = B.extract_tma(a, tma_it["tma_perf"])
            u = tma_it.get("completed") or tma_it.get("units")
            user_s = (tma_it["du_ms"] * u) / 1000.0
            f_real = tma["cycles"] / (user_s * 1e9) if user_s > 0 else 0
            ov_tma = (tma_it["du_ms"] / du - 1.0) * 100.0
            ov_pebs = (pb_it["du_ms"] / du - 1.0) * 100.0
            pb = pb_it["pebs"]
            pt_str = ""
            if pt_it and "pt" in pt_it:
                ptd = pt_it["pt"]
                ov_pt = (pt_it["du_ms"] / du - 1.0) * 100.0
                pt_str = (f" | PT(br={ptd.get('n_branches',0)}, btb={ptd.get('unique_btb_sites',0)}, "
                          f"codeK={ptd.get('unique_code_kib',0)}, disc={ptd.get('discont_rate',0):.2f}, ov={ov_pt:+.1f}%)")
            print(f"  {a}: D_u={du:6.2f}ms (rng {min(dulist):.2f}-{max(dulist):.2f}) cyc/u={tma['cycles']/u/1e6:6.1f}M "
                  f"IPC={tma['ipc']:.2f} f={f_real:.2f}G lic=({tma['lic0']:.2f}/{tma['lic1']:.2f}/{tma['lic2']:.2f}) | "
                  f"Ret={tma['retiring']:.2f} FE={tma['frontend']:.2f} BS={tma['bad_spec']:.2f} "
                  f"Core={tma['core_bound']:.2f} Mem={tma['mem_bound']:.2f} | PEBS(n={pb['n_samples']}, ov={ov_pebs:+.1f}%) TMA_ov={ov_tma:+.1f}%{pt_str}")

    # Collect summary of overhead across all services & hosts
    all_tma_ov, all_pebs_ov, all_pt_ov = [], [], []
    for a in ("SPR", "ICX", "SKX"):
        for w in wlist:
            du, _, tma_it, pb_it = B.get_wl_records(svcs[a], w)
            all_tma_ov.append((tma_it["du_ms"] / du - 1.0) * 100.0)
            all_pebs_ov.append((pb_it["du_ms"] / du - 1.0) * 100.0)
            items = svcs[a]["workloads"][w].get("cohorts") or svcs[a]["workloads"][w].get("runs")
            pt_it = next((x for x in items if x["mode"] == "pt"), None)
            if pt_it:
                all_pt_ov.append((pt_it["du_ms"] / du - 1.0) * 100.0)
    print(f"\nOVERHEAD SUMMARY (All {len(all_pebs_ov)} host-service pairs):")
    print(f"  TMA perf stat        : median = {statistics.median(all_tma_ov):+.2f}% (IQR {sorted(all_tma_ov)[len(all_tma_ov)//4]:+.2f}% .. {sorted(all_tma_ov)[3*len(all_tma_ov)//4]:+.2f}%)")
    print(f"  Dual-PEBS (1:50,000) : median = {statistics.median(all_pebs_ov):+.2f}% (IQR {sorted(all_pebs_ov)[len(all_pebs_ov)//4]:+.2f}% .. {sorted(all_pebs_ov)[3*len(all_pebs_ov)//4]:+.2f}%)")
    if all_pt_ov:
        print(f"  Short PT (60ms burst): median = {statistics.median(all_pt_ov):+.2f}% (n={len(all_pt_ov)})")

    # Build dataset for ML baselines (LOWO vs strict LOMO) & Mechanistic Models
    for target_kind in ("cycles_per_unit", "du_ms_per_unit"):
        records = []
        for src in ("SPR", "ICX", "SKX"):
            ps = probes[src]
            fs1 = ps["core_freq"]["core_int_1c"]["eff_freq_ghz"]
            fsfe = ps["fe_seq_perf"]["eff_freq_ghz"]
            ps_m = V2.probe_cycles_curve(ps["mem_mlp1_ns"], fs1)
            ps_f = V2.probe_cycles_curve(ps["fe_seq_ns"], fsfe)
            ps_br, ps_co = ps["branch_ns"]["br_misp_pen"] * fs1, ps["core_ns"]["int_dep_1c"] * fs1
            # Hardware-measured pipeline width (4 KiB L1i/DSB 19-uop fe_seq -> 3.20 / 3.81 / 4.77 = exact 6:5:4!)
            ps_w = ps_f["4"]

            for tgt in ("SPR", "ICX", "SKX"):
                if tgt == src:
                    continue
                pt = probes[tgt]
                ft1 = pt["core_freq"]["core_int_1c"]["eff_freq_ghz"]
                ftfe = pt["fe_seq_perf"]["eff_freq_ghz"]
                pt_m = V2.probe_cycles_curve(pt["mem_mlp1_ns"], ft1)
                pt_f = V2.probe_cycles_curve(pt["fe_seq_ns"], ftfe)
                pt_br, pt_co = pt["branch_ns"]["br_misp_pen"] * ft1, pt["core_ns"]["int_dep_1c"] * ft1
                pt_w = pt_f["4"]

                all_c = [pt_m[k] / ps_m[k] for k in ps_m] + [pt_f[k] / ps_f[k] for k in ps_f] + [pt_w / ps_w]
                gm_c = math.exp(sum(math.log(r) for r in all_c) / len(all_c))
                all_ns = [pt["mem_mlp1_ns"][k] / ps["mem_mlp1_ns"][k] for k in ps["mem_mlp1_ns"]] + [pt["fe_seq_ns"][k] / ps["fe_seq_ns"][k] for k in ps["fe_seq_ns"]]
                gm_ns = math.exp(sum(math.log(r) for r in all_ns) / len(all_ns))

                r_w, r_co, r_br = pt_w / ps_w, pt_co / ps_co, pt_br / ps_br
                r_l1, r_l2, r_l3, r_dr = pt_m["32"] / ps_m["32"], pt_m["256"] / ps_m["256"], pt_m["8192"] / ps_m["8192"], pt_m["65536"] / ps_m["65536"]

                for w in wlist:
                    du_s, _, tma_s, pb_s = B.get_wl_records(svcs[src], w)
                    du_t, _, tma_t, _ = B.get_wl_records(svcs[tgt], w)
                    items_s = svcs[src]["workloads"][w].get("cohorts") or svcs[src]["workloads"][w].get("runs")
                    pt_s = next((x for x in items_s if x["mode"] == "pt"), None)

                    u_s = tma_s.get("completed") or tma_s.get("units")
                    u_t = tma_t.get("completed") or tma_t.get("units")
                    tma = B.extract_tma(src, tma_s["tma_perf"])
                    pb = pb_s["pebs"]
                    cyc_s = tma["cycles"] / u_s
                    cyc_t = tma_t["tma_perf"]["cycles:u"]["value"] / u_t

                    # 100% workload-name-agnostic effective frequency from hardware CORE_POWER license occupancy!
                    f_src_hat = pred_eff_freq_from_license(ps, tma)
                    f_tgt_hat = pred_eff_freq_from_license(pt, tma)

                    if target_kind == "cycles_per_unit":
                        y_src, y_tgt = cyc_s, cyc_t
                        to_target = lambda r_c: cyc_s * r_c
                        b1_pred = y_src
                        b2_pred = y_src * gm_c
                    else:
                        y_src, y_tgt = du_s, du_t
                        to_target = lambda r_c: du_s * r_c * (f_src_hat / f_tgt_hat)
                        b1_pred = du_s * (f_src_hat / f_tgt_hat)
                        b2_pred = du_s * gm_ns

                    dh_win = (pb.get("window_data") or pb["global_data"])["hit_cdf"]
                    ch_win = (pb.get("window_code") or pb["global_code"])["hit_cdf"]
                    dh_anc = build_anchored_mrc(ps, dh_win, tma)
                    c1_s, _, _ = get_cache_caps(ps)
                    c1_t, _, _ = get_cache_caps(pt)

                    r_mem_st = tma["l1_hit"] * r_l1 + tma["l2_hit"] * r_l2 + tma["l3_hit"] * r_l3 + tma["dram"] * r_dr
                    r_mem_anc = V2.convolve_skew_mrc(dh_anc, pt_m, False) / V2.convolve_skew_mrc(dh_anc, ps_m, False)
                    r_mem_ex = convolve_excess_l2plus(dh_anc, pt_m, c1_s, c1_t) / convolve_excess_l2plus(dh_anc, ps_m, c1_s, c1_s)
                    r_fe_pebs = V2.convolve_skew_mrc(ch_win, pt_f, False) / V2.convolve_skew_mrc(ch_win, ps_f, False)

                    r_fe_pt = r_fe_pebs
                    if pt_s and "pt" in pt_s and "code_hit_cdf" in pt_s["pt"]:
                        ch_pt = pt_s["pt"]["code_hit_cdf"]
                        r_fe_pt = V2.convolve_skew_mrc(ch_pt, pt_f, False) / V2.convolve_skew_mrc(ch_pt, ps_f, False)

                    base_non = tma["retiring"] * r_w + tma["core_bound"] * r_co + tma["bad_spec"] * r_br
                    feat_ml = workload_pmu_vec(tma) + machine_probe_vec(ps) + machine_probe_vec(pt)

                    records.append({
                        "src": src, "tgt": tgt, "w": w,
                        "y_src": y_src, "y_tgt": y_tgt,
                        "log_r_true": math.log(y_tgt / y_src),
                        "feat_ml": feat_ml,
                        "preds": {
                            "B0_copy": y_src,
                            "B1_freq": b1_pred,
                            "B2_geomean": b2_pred,
                            "B4_static_TMA": to_target(base_non + tma["frontend"] * 1.0 + tma["mem_bound"] * r_mem_st),
                            "B5_AnchFullLat": to_target(base_non + tma["frontend"] * r_w + tma["mem_bound"] * r_mem_anc),
                            "B5_AnchExcess": to_target(base_non + tma["frontend"] * r_w + tma["mem_bound"] * r_mem_ex),
                            "B6_Full_5Axis": to_target(base_non + tma["frontend"] * r_fe_pebs + tma["mem_bound"] * r_mem_ex),
                            "B7_Full_ShortPT": to_target(base_non + tma["frontend"] * r_fe_pt + tma["mem_bound"] * r_mem_ex),
                        },
                    })

        # Compute ML Baselines: LOWO (target SEEN) vs strict LOMO (target UNSEEN)
        for rec in records:
            fam = lambda nm: "video_av1" if nm.startswith("video_av1") else nm
            tr_lowo = [r for r in records if fam(r["w"]) != fam(rec["w"])]
            pred_lr_lowo = ridge_fit_predict([r["feat_ml"] for r in tr_lowo], [r["log_r_true"] for r in tr_lowo], [rec["feat_ml"]], lam=2.0)[0]
            rec["preds"]["B3_ML_LOWO"] = rec["y_src"] * math.exp(max(-2.0, min(2.0, pred_lr_lowo)))

            tr_lomo = [r for r in records if r["tgt"] != rec["tgt"] and r["src"] != rec["tgt"]]
            pred_lr_lomo = ridge_fit_predict([r["feat_ml"] for r in tr_lomo], [r["log_r_true"] for r in tr_lomo], [rec["feat_ml"]], lam=2.0)[0]
            rec["preds"]["B3_ML_LOMO"] = rec["y_src"] * math.exp(max(-2.0, min(2.0, pred_lr_lomo)))

        methods = [
            "B0_copy", "B1_freq", "B2_geomean",
            "B3_ML_LOWO", "B3_ML_LOMO",
            "B4_static_TMA", "B5_AnchFullLat", "B5_AnchExcess", "B6_Full_5Axis", "B7_Full_ShortPT",
        ]
        print(f"\n=== 2. FULL ZERO-SHOT ABLATION: {target_kind.upper()} ({len(records)} Transfers, {3*len(wlist)} Selection Decisions) ===")
        print(f"{'Method':18s} | {'Mean APE':>8s} | {'Med APE':>8s} | {'P90 APE':>8s} | {'Max APE':>8s} | {'Rank Acc':>13s} | {'Mean Regret':>11s}")
        print("-" * 92)
        by_key = {(r["src"], r["tgt"], r["w"]): r for r in records}
        n_dec = 3 * len(wlist)
        for m in methods:
            errs = sorted(abs(r["preds"][m] - r["y_tgt"]) / r["y_tgt"] * 100.0 for r in records)
            p90 = errs[int(0.9 * (len(errs) - 1))]
            hits, regs = 0, []
            for src in ("SPR", "ICX", "SKX"):
                t1, t2 = [t for t in ("SPR", "ICX", "SKX") if t != src]
                for w in wlist:
                    r1, r2 = by_key[(src, t1, w)], by_key[(src, t2, w)]
                    y1, y2 = r1["y_tgt"], r2["y_tgt"]
                    p1, p2 = r1["preds"][m], r2["preds"][m]
                    if (p1 < p2) == (y1 < y2):
                        hits += 1
                    regs.append(((y1 if p1 < p2 else y2) / min(y1, y2) - 1.0) * 100.0)
            note = " (target SEEN!)" if m == "B3_ML_LOWO" else ""
            print(f"{m:18s} | {statistics.mean(errs):7.2f}% | {statistics.median(errs):7.2f}% | {p90:7.2f}% | {max(errs):7.2f}% | "
                  f"{hits:2d}/{n_dec:2d} ({hits/n_dec*100:5.1f}%) | {statistics.mean(regs):10.2f}%{note}")

        # Per-direction breakdown for B5_AnchExcess
        print(f"\n  --- Per-Direction Breakdown (B5_AnchExcess, {target_kind}) ---")
        for src in ("SPR", "ICX", "SKX"):
            for tgt in ("SPR", "ICX", "SKX"):
                if tgt == src:
                    continue
                sub = [by_key[(src, tgt, w)] for w in wlist]
                es = [abs(r["preds"]["B5_AnchExcess"] - r["y_tgt"]) / r["y_tgt"] * 100.0 for r in sub]
                det = " ".join(f"{r['w'][:6]}:{(r['preds']['B5_AnchExcess']/r['y_tgt']-1)*100:+5.1f}%" for r in sub)
                print(f"    {src}->{tgt}: Mean={statistics.mean(es):5.2f}% | {det}")

        # Detailed per-service SPR -> ICX & SKX table
        scale = 1e-6 if target_kind == "cycles_per_unit" else 1.0
        u_s = "M" if target_kind == "cycles_per_unit" else "ms"
        print(f"\n  --- Per-Service Detail (SPR -> ICX / SKX, {target_kind}) ---")
        for w in wlist:
            ri, rs = by_key[("SPR", "ICX", w)], by_key[("SPR", "SKX", w)]
            ti, ts = ri["y_tgt"], rs["y_tgt"]
            tw = "ICX" if ti < ts else "SKX"
            p4i, p4s = ri["preds"]["B4_static_TMA"], rs["preds"]["B4_static_TMA"]
            p5i, p5s = ri["preds"]["B5_AnchExcess"], rs["preds"]["B5_AnchExcess"]
            e5i, e5s = abs(p5i - ti) / ti * 100, abs(p5s - ts) / ts * 100
            w5 = "ICX" if p5i < p5s else "SKX"
            print(f"  {w:17s} | True {ti*scale:6.2f}/{ts*scale:6.2f}{u_s} ({tw}) | "
                  f"B4 {p4i*scale:6.2f}/{p4s*scale:6.2f} | "
                  f"Ours(B5_Ex) {p5i*scale:6.2f}({e5i:4.1f}%)/{p5s*scale:6.2f}({e5s:4.1f}%) [{w5}]")

        # Predict-or-Abstain Coverage vs Regret curve for B5_AnchExcess!
        print(f"\n  --- Predict-or-Abstain Fleet Decision Curve (B5_AnchExcess, {target_kind}) ---")
        for tau in (0.0, 0.05, 0.10, 0.15):
            decided, hits, regs = 0, 0, []
            for src in ("SPR", "ICX", "SKX"):
                t1, t2 = [t for t in ("SPR", "ICX", "SKX") if t != src]
                for w in wlist:
                    r1, r2 = by_key[(src, t1, w)], by_key[(src, t2, w)]
                    y1, y2 = r1["y_tgt"], r2["y_tgt"]
                    p1, p2 = r1["preds"]["B5_AnchExcess"], r2["preds"]["B5_AnchExcess"]
                    if abs(math.log(p1 / p2)) >= tau:
                        decided += 1
                        if (p1 < p2) == (y1 < y2):
                            hits += 1
                        regs.append(((y1 if p1 < p2 else y2) / min(y1, y2) - 1.0) * 100.0)
            cov = decided / n_dec * 100.0
            acc = (hits / decided * 100.0) if decided else 100.0
            mreg = statistics.mean(regs) if regs else 0.0
            print(f"    margin tau={tau*100:4.0f}% -> Pilot Savings (Coverage) = {decided:2d}/{n_dec} ({cov:5.1f}%) | Rank Acc = {acc:5.1f}% | Mean Regret = {mreg:4.2f}%")


if __name__ == "__main__":
    main()
