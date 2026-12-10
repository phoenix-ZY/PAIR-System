"""Pre-registered zero-tuning blind predictor for ANY unseen target CPU host (e.g., EMR, GNR, AMD Zen4/5).

Step 1 (Pre-deployment blind prediction — BEFORE running any workload on the new host):
  python3 tiered_transport/model/predict_new_host.py --target-probe EMR.json --out EMR_blind_predictions.json

Step 2 (Post-hoc blind evaluation — AFTER collecting ground-truth services on the new host):
  python3 tiered_transport/model/predict_new_host.py --target-probe EMR.json --target-services EMR_services.json --out EMR_blind_eval.json
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys

HERE = Path(__file__).resolve().parent
PKG = HERE.parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import analyze_killtest_b as B
import analyze_killtest_b_v2 as V2
import evaluate_full_ablation as E
import evaluate_tiered_paper as T

SOURCE_HOSTS = ("SPR", "ICX", "SKX")


def predict_pair(probe_src, probe_tgt, src_arch, src_wd):
    items = src_wd.get("cohorts") or src_wd.get("runs")
    tma_it = next(x for x in items if x["mode"] == "tma")
    pb_it = next(x for x in items if x["mode"] == "pebs")
    pt_it = next((x for x in items if x["mode"] == "pt"), None)

    merged = T.merge_tma_passes(tma_it)
    tma = B.extract_tma(src_arch, merged)
    units = T.get_p1_units(tma_it)
    cyc_s = tma["cycles"] / units
    du_s = src_wd["native_du_ms_med"]

    pend = merged.get("l1d_pend_miss.pending:u", {}).get("value", 0.0)
    pcyc = merged.get("l1d_pend_miss.pending_cycles:u", {}).get("value", 0.0)
    mlp_eff = (pend / pcyc) if pcyc > 0 else 1.0
    dh_win = (pb_it["pebs"].get("window_data") or pb_it["pebs"]["global_data"])["hit_cdf"]
    pt_simd = pt_it.get("pt_simd") if pt_it else None

    fs1 = probe_src["core_freq"]["core_int_1c"]["eff_freq_ghz"]
    ft1 = probe_tgt["core_freq"]["core_int_1c"]["eff_freq_ghz"]
    fsfe = probe_src["fe_seq_perf"]["eff_freq_ghz"]
    ftfe = probe_tgt["fe_seq_perf"]["eff_freq_ghz"]

    r_w = (probe_tgt["fe_seq_ns"]["4"] * ftfe) / (probe_src["fe_seq_ns"]["4"] * fsfe)
    r_co = (probe_tgt["core_ns"]["int_dep_1c"] * ft1) / (probe_src["core_ns"]["int_dep_1c"] * fs1)
    r_br = (probe_tgt["branch_ns"]["br_misp_pen"] * ft1) / (probe_src["branch_ns"]["br_misp_pen"] * fs1)

    c1_s, _, _ = E.get_cache_caps(probe_src)
    c1_t, _, _ = E.get_cache_caps(probe_tgt)
    c_start = min(c1_s, c1_t)

    ps_mreal = T.build_mlp_curve(probe_src, mlp_eff)
    pt_mreal = T.build_mlp_curve(probe_tgt, mlp_eff)
    t2_trig = T.should_trigger_tier2_pebs(probe_src, probe_tgt, tma)

    cdf_use = (
        T.build_anchored_pebs_with_spill(probe_src, dh_win, tma, c_start)
        if t2_trig
        else T.build_powerlaw_mrc(probe_src, tma, c_start)
    )
    r_mem = T.convolve_excess_symmetric(cdf_use, pt_mreal, c_start, c1_t) / T.convolve_excess_symmetric(cdf_use, ps_mreal, c_start, c1_s)
    r_cyc = (tma["retiring"] + tma["frontend"]) * r_w + tma["core_bound"] * r_co + tma["bad_spec"] * r_br + tma["mem_bound"] * r_mem

    fs_eff, ft_eff, t3_trig = T.pred_freq(probe_src, probe_tgt, tma, pt_simd, t3_mode="pmu_anchored", use_harmonic=True)
    fq = fs_eff / ft_eff
    return {
        "src_cyc_per_unit": cyc_s,
        "pred_cyc_per_unit": cyc_s * r_cyc,
        "src_du_ms": du_s,
        "pred_du_ms": du_s * r_cyc * fq,
        "r_cyc": round(r_cyc, 4),
        "freq_ratio": round(fq, 4),
        "r_mem": round(r_mem, 4),
        "mlp_eff": round(mlp_eff, 3),
        "tier2_pebs_triggered": bool(t2_trig),
        "tier3_pt_triggered": bool(t3_trig),
    }


def main():
    ap = argparse.ArgumentParser(description="Generate or evaluate zero-tuning blind predictions for an unseen target CPU.")
    ap.add_argument("--target-probe", required=True, help="Path to newly measured probes_5axis_v2 JSON on target host")
    ap.add_argument("--target-services", default="", help="Optional ground-truth services JSON on target host for blind evaluation")
    ap.add_argument("--ref-probes", default=str(PKG / "reference_results" / "probes_5axis_v2"))
    ap.add_argument("--ref-services", default=str(PKG / "reference_results" / "pubv3_dcperf6of6_9cfg"))
    ap.add_argument("--out", default="", help="Optional output JSON path")
    args = ap.parse_args()

    ref_probe_dir = Path(args.ref_probes)
    ref_svc_dir = Path(args.ref_services)
    tgt_probe_path = Path(args.target_probe)
    tgt_probe = json.loads(tgt_probe_path.read_text(encoding="utf-8"))
    tgt_arch = tgt_probe.get("arch", tgt_probe_path.stem)

    probes = {h: json.loads((ref_probe_dir / f"{h}.json").read_text(encoding="utf-8")) for h in SOURCE_HOSTS}
    svcs = {h: json.loads((ref_svc_dir / f"{h}.json").read_text(encoding="utf-8")) for h in SOURCE_HOSTS}
    tgt_svcs = json.loads(Path(args.target_services).read_text(encoding="utf-8")) if args.target_services else None

    wlist = sorted(set(svcs["SPR"]["workloads"]) & set(svcs["ICX"]["workloads"]) & set(svcs["SKX"]["workloads"]))
    model_sha = hashlib.sha256((HERE / "evaluate_tiered_paper.py").read_bytes()).hexdigest()

    out = {
        "target_arch": tgt_arch,
        "target_probe_sha256": hashlib.sha256(tgt_probe_path.read_bytes()).hexdigest(),
        "frozen_model_sha256": model_sha,
        "predictions": {},
    }

    cyc_errs, du_errs = [], []
    print(f"=== ZERO-TUNING BLIND PROJECTION -> {tgt_arch} (model SHA256={model_sha[:12]}) ===")
    print(f"{'Workload':20s} | {'SPR->Tgt Du':>11s} | {'ICX->Tgt Du':>11s} | {'SKX->Tgt Du':>11s} | {'GeoMean Du':>10s} | {'T2/T3':>5s}" + (f" | {'True Du':>9s} | {'MeanAPE':>7s}" if tgt_svcs else ""))
    print("-" * (105 if tgt_svcs else 82))

    for w in wlist:
        by_src = {}
        for s in SOURCE_HOSTS:
            by_src[s] = predict_pair(probes[s], tgt_probe, s, svcs[s]["workloads"][w])
        gm_du = math.exp(sum(math.log(by_src[s]["pred_du_ms"]) for s in SOURCE_HOSTS) / len(SOURCE_HOSTS))
        gm_cyc = math.exp(sum(math.log(by_src[s]["pred_cyc_per_unit"]) for s in SOURCE_HOSTS) / len(SOURCE_HOSTS))
        t2_n = sum(int(by_src[s]["tier2_pebs_triggered"]) for s in SOURCE_HOSTS)
        t3_n = sum(int(by_src[s]["tier3_pt_triggered"]) for s in SOURCE_HOSTS)
        rec = {"by_source": by_src, "consensus_du_ms": round(gm_du, 4), "consensus_cyc_per_unit": round(gm_cyc, 2)}

        extra_s = ""
        if tgt_svcs and w in tgt_svcs.get("workloads", {}):
            twd = tgt_svcs["workloads"][w]
            true_du = twd["native_du_ms_med"]
            t_it = next(x for x in (twd.get("cohorts") or twd.get("runs")) if x["mode"] == "tma")
            t_m = T.merge_tma_passes(t_it)
            true_cyc = t_m["cycles:u"]["value"] / T.get_p1_units(t_it)
            w_du_apes = [abs(by_src[s]["pred_du_ms"] / true_du - 1.0) * 100.0 for s in SOURCE_HOSTS]
            w_cyc_apes = [abs(by_src[s]["pred_cyc_per_unit"] / true_cyc - 1.0) * 100.0 for s in SOURCE_HOSTS]
            du_errs.extend(w_du_apes); cyc_errs.extend(w_cyc_apes)
            rec["ground_truth"] = {
                "true_du_ms": true_du, "true_cyc_per_unit": true_cyc,
                "du_ape_by_src_pct": {s: round(a, 2) for s, a in zip(SOURCE_HOSTS, w_du_apes)},
                "cyc_ape_by_src_pct": {s: round(a, 2) for s, a in zip(SOURCE_HOSTS, w_cyc_apes)},
            }
            extra_s = f" | {true_du:9.2f} | {statistics.mean(w_du_apes):6.2f}%"

        out["predictions"][w] = rec
        print(
            f"{w:20s} | {by_src['SPR']['pred_du_ms']:11.2f} | {by_src['ICX']['pred_du_ms']:11.2f} | "
            f"{by_src['SKX']['pred_du_ms']:11.2f} | {gm_du:10.2f} | {t2_n}/{t3_n:>3d}{extra_s}"
        )

    if du_errs:
        out["blind_eval_summary"] = {
            "n_transfers": len(du_errs),
            "cycles_per_unit_mape_pct": round(statistics.mean(cyc_errs), 3),
            "du_ms_mape_pct": round(statistics.mean(du_errs), 3),
        }
        print(f"\nBLIND EVAL SUMMARY ({len(du_errs)} transfers -> {tgt_arch}): cycles/unit MAPE = {statistics.mean(cyc_errs):.2f}% | D_u MAPE = {statistics.mean(du_errs):.2f}%")

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(out, indent=2), encoding="utf-8")
        print("SAVED:", out_p)


if __name__ == "__main__":
    main()
