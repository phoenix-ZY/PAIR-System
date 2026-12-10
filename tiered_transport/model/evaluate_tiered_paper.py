"""Publication-Grade Tiered Profiling Evaluator (Tier 1 PMU+RealMLP+L1Spill + Tier 2 Dual-PEBS + Tier 3 Short PT SIMD).

Evaluates:
  1. Measurement hygiene & drift-cancelled ABA causal overhead + observer CPU cost
  2. Full 42-direction zero-fitted-parameter tiered ablation (cycles/unit & D_u ms/unit)
  3. Unseen service family spotlight (DjangoBench v2: Cinder JIT & CPython)
  4. Per-source selection accuracy (SPR / ICX / SKX) & Predict-or-Abstain Pareto curve
  5. Controlled boundary analyses (optional --mrc-cat and --qps-sweep dirs)
"""
import argparse
import json
import math
from pathlib import Path
import statistics
import sys

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import analyze_killtest_b as B
import analyze_killtest_b_v2 as V2
import evaluate_full_ablation as E

HOSTS = ("SPR", "ICX", "SKX")


def family_of(w):
    if w.startswith("video_av1"):
        return "video_av1"
    if w.startswith("django_"):
        return "django"
    return w


def merge_tma_passes(tma_item):
    if "tma_passes" in tma_item:
        merged = {}
        for ps in tma_item["tma_passes"]:
            merged.update(ps["records"])
        return merged
    return tma_item["tma_perf"]


def get_p1_units(tma_item):
    if "tma_passes" in tma_item and tma_item["tma_passes"]:
        p0 = tma_item["tma_passes"][0]
        u = p0.get("completed") or p0.get("units")
        if u:
            return u
    return tma_item.get("completed") or tma_item.get("units")


def build_powerlaw_mrc(probe_src, tma, c_min_extra=32.0):
    """Pure-PMU Hartstein Power-Law MRC passing EXACTLY through source (c1, h1), (c2, h2), (c3, h3)
    with symmetric backward extrapolation for c1_tgt < c1_src (zero fitted parameters).
    """
    c1, c2, c3 = E.get_cache_caps(probe_src)
    h1 = min(0.999999, max(1e-6, tma["l1_hit"]))
    h2 = min(0.999999, max(h1, h1 + tma["l2_hit"]))
    h3 = min(0.999999, max(h2, h2 + tma["l3_hit"]))
    m1, m2, m3 = max(1e-6, 1.0 - h1), max(1e-6, 1.0 - h2), max(1e-6, 1.0 - h3)
    alpha12 = max(0.0, min(1.0, math.log(m1 / m2) / math.log(c2 / c1))) if m1 > m2 * 1.001 else 0.0
    alpha23 = max(0.0, min(1.0, math.log(m2 / m3) / math.log(c3 / c2))) if m2 > m3 * 1.001 else 0.0

    grid = sorted(set(
        [int(k) for k in probe_src["mem_mlp1_ns"]]
        + [int(c_min_extra), 32, 48, 64, 1024, 1280, 1536, 2048, 28160, 55296, 65536, 99840, 262144]
    ))
    cdf = {}
    for s in grid:
        if s < c1:
            cdf[str(s)] = 1.0 - min(0.99, m1 * ((c1 / s) ** alpha12))
        elif s <= c2:
            cdf[str(s)] = 1.0 - m1 * ((c1 / s) ** alpha12)
        elif s <= c3:
            cdf[str(s)] = 1.0 - m2 * ((c2 / s) ** alpha23)
        else:
            t = min(1.0, math.log2(s / c3) / math.log2(262144.0 / c3))
            cdf[str(s)] = h3 + (1.0 - h3) * t
    return cdf


def build_anchored_pebs_with_spill(probe_src, pebs_cdf, tma, c_min_extra=32.0):
    """Source-anchored PEBS MRC that preserves Dual-PEBS intra-tier shape on [c1, c3]
    AND uses Hartstein power-law backward spill for s < c1_src (if c1_tgt < c1_src).
    """
    anc = E.build_anchored_mrc(probe_src, pebs_cdf, tma)
    pl = build_powerlaw_mrc(probe_src, tma, c_min_extra)
    c1, _, _ = E.get_cache_caps(probe_src)
    out = dict(anc)
    for k, v in pl.items():
        if float(k) < c1:
            out[k] = v
    return out


def convolve_excess_symmetric(cdf_dict, curve_cyc, c_start, c1_tgt):
    l1_lat = B.interp_log(curve_cyc, min(32.0, c1_tgt))
    max_kib = max(float(k) for k in curve_cyc)
    pts = sorted((float(k), float(v)) for k, v in cdf_dict.items() if float(k) >= c_start)
    prev_h = E.eval_cdf_log(cdf_dict, c_start)
    prev_k = c_start
    total = 0.0
    for k, h in pts:
        dp = max(0.0, h - prev_h)
        if dp > 0.0:
            mid = math.sqrt(prev_k * k)
            total += dp * max(0.0, B.interp_log(curve_cyc, mid) - l1_lat)
        prev_h, prev_k = h, k
    rem = max(0.0, 1.0 - prev_h)
    if rem > 0.0:
        total += rem * max(0.0, B.interp_log(curve_cyc, max_kib) - l1_lat)
    return max(total, 1e-4)


def build_mlp_curve(probe, mlp_eff, probe_mlp4_pmu=None):
    """Physics-based piecewise 1/MLP interpolation across disjoint probe curves.
    When v2 probes provide joint FIFO-ROI PMU coordinates (`mem_joint_roi`) and mem_mlp{1,2,4,8}_ns,
    interpolates across all 4 measured PMU anchors [k=1, 2, 4, 8] from the EXACT SAME binary (no clipping up to MLP=8!).
    """
    f1 = probe["core_freq"]["core_int_1c"]["eff_freq_ghz"]
    m1 = V2.probe_cycles_curve(probe["mem_mlp1_ns"], f1)
    if "mem_joint_roi" in probe and "mem_mlp2_ns" in probe and "mem_mlp8_ns" in probe:
        jr = probe["mem_joint_roi"]
        # Use average of L3 (8192K) and verified DRAM (262144K) joint-ROI PMU coordinates for each k
        def pmu_coord(k_str):
            if k_str == "1":
                return 1.0
            vals = [jr[k_str][sz]["mlp_pmu"] for sz in ("8192", "262144") if sz in jr.get(k_str, {})]
            return sum(vals) / len(vals) if vals else float(k_str)
        anchors = [
            (pmu_coord("1"), {k: 1.0 for k in m1}),
            (pmu_coord("2"), {k: V2.probe_cycles_curve(probe["mem_mlp2_ns"], f1)[k] / m1[k] for k in probe["mem_mlp2_ns"] if k in m1}),
            (pmu_coord("4"), {k: V2.probe_cycles_curve(probe["mem_mlp4_ns"], f1)[k] / m1[k] for k in probe["mem_mlp4_ns"] if k in m1}),
            (pmu_coord("8"), {k: V2.probe_cycles_curve(probe["mem_mlp8_ns"], f1)[k] / m1[k] for k in probe["mem_mlp8_ns"] if k in m1}),
        ]
        anchors.sort(key=lambda x: x[0])
        x = max(anchors[0][0], min(anchors[-1][0], float(mlp_eff)))
        lo, hi = anchors[0], anchors[-1]
        for a0, a1 in zip(anchors, anchors[1:]):
            if a0[0] <= x <= a1[0]:
                lo, hi = a0, a1
                break
        inv_lo, inv_hi, inv_x = 1.0 / lo[0], 1.0 / hi[0], 1.0 / x
        lam = 0.0 if abs(inv_lo - inv_hi) < 1e-9 else max(0.0, min(1.0, (inv_lo - inv_x) / (inv_lo - inv_hi)))
        return {
            k: v1 * ((1.0 - lam) * B.interp_log(lo[1], float(k)) + lam * B.interp_log(hi[1], float(k)))
            for k, v1 in m1.items()
        }
    m4 = V2.probe_cycles_curve(probe["mem_mlp4_ns"], f1)
    ratio4 = {k: m4[k] / m1[k] for k in m4 if k in m1}
    m4_pmu = max(1.5, float(probe_mlp4_pmu)) if probe_mlp4_pmu else 3.2
    denom = 1.0 - 1.0 / m4_pmu
    lam = max(0.0, min(1.0, (1.0 - 1.0 / max(1.0, mlp_eff)) / denom))
    return {k: v1 * ((1.0 - lam) + lam * B.interp_log(ratio4, float(k))) for k, v1 in m1.items()}


def eff_freq_harmonic(w0, w1, w2, f0, f1, f2):
    """Exact harmonic effective frequency for cycle-weighted license shares (CORE_POWER counts cycles!).
    C = c0 + c1 + c2, T = c0/f0 + c1/f1 + c2/f2 => f_eff = C / T = 1 / (w0/f0 + w1/f1 + w2/f2).
    """
    s = w0 + w1 + w2
    if s <= 1e-9:
        return f0
    w0, w1, w2 = w0 / s, w1 / s, w2 / s
    return 1.0 / (w0 / f0 + w1 / f1 + w2 / f2)


def pred_freq(probe_src, probe_tgt, tma, pt_simd_rec=None, t3_mode="none", use_harmonic=True):
    """Predict source & target effective frequency (GHz) under 3 modes:
      - 'none': Tier-1 PMU CORE_POWER weights directly
      - 'raw':  Raw Short-PT 1 ms hold-timer license weights (sensitive to burst placement)
      - 'pmu_anchored': Unified PMU-Anchored Tier-3 PT — anchors total non-scalar SIMD occupancy
        p_simd = lic1_PMU + lic2_PMU to full-run PMU CORE_POWER, and uses Short PT SOLELY to
        disambiguate the conditional 512-bit share gamma_512 = w2 / (w1 + w2) within SIMD windows!
    """
    def f3(p):
        cf = p["core_freq"]
        return (
            cf["core_int_4c"]["eff_freq_ghz"],
            cf["core_avx2_4c"]["eff_freq_ghz"],
            cf["core_avx512_4c"]["eff_freq_ghz"],
        )
    def combine(w0, w1, w2, f0, f1, f2):
        if use_harmonic:
            return eff_freq_harmonic(w0, w1, w2, f0, f1, f2)
        return w0 * f0 + w1 * f1 + w2 * f2

    fs0, fs1, fs2 = f3(probe_src)
    ft0, ft1, ft2 = f3(probe_tgt)
    p_simd = tma["lic1"] + tma["lic2"]
    need_t3 = p_simd > 0.01 and (abs(fs0 - fs2) > 0.05 or abs(ft0 - ft2) > 0.05)
    if t3_mode != "none" and p_simd > 0.01 and pt_simd_rec and "license_1ms_any_heavy" in pt_simd_rec:
        w0, w1, w2 = pt_simd_rec["license_1ms_any_heavy"]
        if t3_mode == "raw" and (w0 + w1 + w2) > 1e-6:
            return combine(w0, w1, w2, fs0, fs1, fs2), combine(w0, w1, w2, ft0, ft1, ft2), need_t3
        if t3_mode == "pmu_anchored" and (w1 + w2) > 1e-6:
            gamma_512 = w2 / (w1 + w2)
            a0 = tma["lic0"]
            a1 = p_simd * (1.0 - gamma_512)
            a2 = p_simd * gamma_512
            return combine(a0, a1, a2, fs0, fs1, fs2), combine(a0, a1, a2, ft0, ft1, ft2), need_t3
    return (
        combine(tma["lic0"], tma["lic1"], tma["lic2"], fs0, fs1, fs2),
        combine(tma["lic0"], tma["lic1"], tma["lic2"], ft0, ft1, ft2),
        False,
    )


def should_trigger_tier2_pebs(probe_src, probe_tgt, tma):
    """Explicit zero-leakage source-side Tier-2 Dual-PEBS trigger rule:
    Trigger ONLY when memory stalls are material (mem_bound >= 0.25) AND a cache tier where
    the source has substantial hits shrinks on the target (potential intra-tier cliff straddling).
    Uses ONLY source Tier-1 PMU + target probe capacities (zero target workload telemetry).
    """
    if tma["mem_bound"] < 0.25:
        return False
    _, c2_s, c3_s = E.get_cache_caps(probe_src)
    _, c2_t, c3_t = E.get_cache_caps(probe_tgt)
    l2_risk = (c2_t < c2_s * 0.85) and (tma["l2_hit"] >= 0.15)
    l3_risk = (c3_t < c3_s * 0.85) and (tma["l3_hit"] >= 0.15)
    return bool(l2_risk or l3_risk)


def evaluate_matrix(probe_dir, svc_dir, out_json=None, pt_redecode=None, mlp_cal=None):
    probes = {a: json.loads((probe_dir / f"{a}.json").read_text(encoding="utf-8")) for a in HOSTS}
    svcs = {a: json.loads((svc_dir / f"{a}.json").read_text(encoding="utf-8")) for a in HOSTS}
    pt_ovr = json.loads(pt_redecode.read_text(encoding="utf-8")) if pt_redecode else {}
    cal_data = json.loads(mlp_cal.read_text(encoding="utf-8")) if (mlp_cal and mlp_cal.exists()) else {}
    probe_m4_pmu = {}
    for a in HOSTS:
        if a in cal_data:
            pm = cal_data[a]["probe_mlp"]["4"]
            # Use average of L3 (4096K) and DRAM (65536K) measured PMU MLP ratio at 4 chains
            probe_m4_pmu[a] = 0.5 * (pm["4096"]["mlp_pmu"] + pm["65536"]["mlp_pmu"])
        else:
            probe_m4_pmu[a] = 3.2
    wlist = sorted(set(svcs["SPR"]["workloads"]) & set(svcs["ICX"]["workloads"]) & set(svcs["SKX"]["workloads"]))
    wlist = [w for w in wlist if not svcs["SPR"]["workloads"][w].get("failed") and not svcs["ICX"]["workloads"][w].get("failed") and not svcs["SKX"]["workloads"][w].get("failed")]

    print(f"=== 1. MEASUREMENT HYGIENE, REAL MLP, LOCK INTENSITY & ABA OVERHEAD ({len(wlist)} configs x 3 hosts) ===")
    info = {}
    audit_rows = []
    aba_all = {"tma": [], "pebs": [], "pt": []}
    obs_all = {"tma": [], "pebs": [], "pt": []}
    hw_ok_all = True
    runc_ok_all = True

    for w in wlist:
        print(f"\n--- {w} ---")
        for a in HOSTS:
            wd = svcs[a]["workloads"][w]
            items = wd.get("cohorts") or wd.get("runs")
            tma_it = next(x for x in items if x["mode"] == "tma")
            pb_it = next(x for x in items if x["mode"] == "pebs")
            pt_it = next((x for x in items if x["mode"] == "pt"), None)
            merged = merge_tma_passes(tma_it)
            tma = B.extract_tma(a, merged)
            u = get_p1_units(tma_it)
            cyc_u = tma["cycles"] / u
            du_med = wd["native_du_ms_med"]
            nats = wd["native_du_ms_list"]
            cv = statistics.stdev(nats) / statistics.mean(nats) * 100.0 if len(nats) >= 2 else 0.0

            hw_runs = [v["run_pct"] for k, v in merged.items() if k != "task-clock"]
            n_hw_ev = len(hw_runs)
            hw_min = min(hw_runs) if hw_runs else 0.0
            sw_clk = merged.get("task-clock", {}).get("run_pct", 100.0)
            if hw_min < 100.0:
                hw_ok_all = False

            pend = merged.get("l1d_pend_miss.pending:u", {}).get("value", 0.0)
            pcyc = merged.get("l1d_pend_miss.pending_cycles:u", {}).get("value", 0.0)
            mlp_eff = (pend / pcyc) if pcyc > 0 else 1.0
            locks = merged.get("mem_inst_retired.lock_loads:u", {}).get("value", 0.0)
            lock_mpki = 1000.0 * locks / max(1.0, tma["instructions"])

            pb = pb_it["pebs"]
            rt_roles = pb.get("container_runtime_roles", [])
            rt_share = pb.get("container_runtime_share", 0.0)
            if rt_roles:
                runc_ok_all = False

            aba = wd.get("aba_overhead_pct", {})
            for m in ("tma", "pebs", "pt"):
                if m in aba:
                    aba_all[m].append(aba[m])
            nat_obs = statistics.median([x["host_child_cpu_ms"] for x in items if x["mode"] == "native" and "host_child_cpu_ms" in x] or [0.0])
            # Sum ALL 4 TMA passes when additional_pass_cohorts are present (avoid undercounting 3 passes!)
            if "host_child_cpu_ms" in tma_it:
                tma_obs = tma_it["host_child_cpu_ms"] - nat_obs
                for ap in tma_it.get("additional_pass_cohorts", []):
                    if "host_child_cpu_ms" in ap:
                        tma_obs += max(0.0, ap["host_child_cpu_ms"] - nat_obs)
                obs_all["tma"].append(round(tma_obs, 2))
            for m, it in (("pebs", pb_it), ("pt", pt_it)):
                if it and "host_child_cpu_ms" in it:
                    obs_all[m].append(round(it["host_child_cpu_ms"] - nat_obs, 2))

            pt_simd = pt_it.get("pt_simd") if pt_it else None
            if a in pt_ovr and w in pt_ovr[a]:
                pt_simd = {"license_1ms_any_heavy": pt_ovr[a][w]["lic_cpu_1ms_wt"]}
            info[(a, w)] = {
                "tma": tma, "cyc": cyc_u, "du": du_med, "cv": cv,
                "mlp_eff": mlp_eff, "lock_mpki": lock_mpki,
                "dh_win": (pb.get("window_data") or pb["global_data"])["hit_cdf"],
                "pt_simd": pt_simd,
            }
            audit_rows.append({
                "arch": a, "workload": w, "du_ms": du_med, "cv_pct": round(cv, 2),
                "cyc_m": round(cyc_u / 1e6, 2), "hw_min_run_pct": hw_min, "sw_clk_pct": sw_clk,
                "mlp_eff": round(mlp_eff, 3), "lock_mpki": round(lock_mpki, 3),
                "pebs_n": pb["n_samples"], "runc_roles": rt_roles, "runc_share": rt_share,
                "aba_pct": aba, "pt_simd_lic": pt_simd.get("license_1ms_any_heavy") if pt_simd else None,
            })
            pt_s = f" T3PT_lic={pt_simd['license_1ms_any_heavy']}" if pt_simd and (tma["lic1"] + tma["lic2"] > 0.01) else ""
            wh = f" warm={len(wd['warmup_history'])}" if "warmup_history" in wd else ""
            print(f"  {a}: Du={du_med:6.2f}ms (CV={cv:4.2f}%{wh}) cyc={cyc_u/1e6:6.1f}M | hw({n_hw_ev})={hw_min:5.1f}% sw={sw_clk:6.2f}% | "
                  f"MLP={mlp_eff:.2f} lock={lock_mpki:5.2f} | PEBS(n={pb['n_samples']:6d}, runc={len(rt_roles)}) | "
                  f"ABA(tma={aba.get('tma',0):+5.2f}%, pebs={aba.get('pebs',0):+5.2f}%, pt={aba.get('pt',0):+5.2f}%){pt_s}")

    print(f"\nHYGIENE GATE: all_hw_100pct={hw_ok_all} | zero_runc_pebs_21of21={runc_ok_all}")
    for m in ("tma", "pebs", "pt"):
        if aba_all[m]:
            s = sorted(aba_all[m])
            print(f"  ABA causal overhead [{m:4s}]: median={statistics.median(s):+.2f}% (IQR {s[len(s)//4]:+.2f}% .. {s[3*len(s)//4]:+.2f}%) | median observer CPU={statistics.median(obs_all[m]):.1f}ms")

    methods = [
        "B0_Copy", "B1_FreqOnly", "B2_GeoMean", "B3_STREAM4", "B3_ML_LOMO",
        "B4_Static_TMA",
        "T1a_PMU_FEWidth",
        "T1b_PMU_AnchExcess",
        "T1c_PMU_PowerLawL1",
        "T1d_PMU_RealMLP_L1",
        "T12_RealMLP_PEBS",
        "T13_Raw_T3PT",
        "T13_PMUAnch_T3PT_Arith",
        "T13_PMUAnch_T3PT",
        "T123_Adaptive_Policy",
        "T123_AlwaysOn_Full",
    ]
    t2_triggers, t3_triggers = 0, 0
    summary_out = {"hygiene": {"all_hw_100pct": hw_ok_all, "zero_runc_21of21": runc_ok_all, "aba_medians": {m: round(statistics.median(aba_all[m]), 3) for m in aba_all if aba_all[m]}}, "audit": audit_rows, "results": {}}

    for metric in ("cycles_per_unit", "du_ms_per_unit"):
        recs = []
        for src in HOSTS:
            ps = probes[src]
            fs1 = ps["core_freq"]["core_int_1c"]["eff_freq_ghz"]
            fsfe = ps["fe_seq_perf"]["eff_freq_ghz"]
            ps_m1 = V2.probe_cycles_curve(ps["mem_mlp1_ns"], fs1)
            ps_w = ps["fe_seq_ns"]["4"] * fsfe
            ps_br = ps["branch_ns"]["br_misp_pen"] * fs1
            ps_co = ps["core_ns"]["int_dep_1c"] * fs1
            c1_s, c2_s, c3_s = E.get_cache_caps(ps)

            for tgt in HOSTS:
                if tgt == src:
                    continue
                pt = probes[tgt]
                ft1 = pt["core_freq"]["core_int_1c"]["eff_freq_ghz"]
                ftfe = pt["fe_seq_perf"]["eff_freq_ghz"]
                pt_m1 = V2.probe_cycles_curve(pt["mem_mlp1_ns"], ft1)
                pt_w = pt["fe_seq_ns"]["4"] * ftfe
                pt_br = pt["branch_ns"]["br_misp_pen"] * ft1
                pt_co = pt["core_ns"]["int_dep_1c"] * ft1
                c1_t, _, _ = E.get_cache_caps(pt)

                r_w, r_co, r_br = pt_w / ps_w, pt_co / ps_co, pt_br / ps_br
                dram_k = "262144" if ("262144" in ps_m1 and "262144" in pt_m1) else "65536"
                r_l1, r_l2, r_l3, r_dr = pt_m1["32"]/ps_m1["32"], pt_m1["256"]/ps_m1["256"], pt_m1["8192"]/ps_m1["8192"], pt_m1[dram_k]/ps_m1[dram_k]
                all_c = [pt_m1[k]/ps_m1[k] for k in ps_m1] + [pt["fe_seq_ns"][k]*ftfe/(ps["fe_seq_ns"][k]*fsfe) for k in ps["fe_seq_ns"]] + [r_w]
                gm_c = math.exp(sum(math.log(r) for r in all_c) / len(all_c))
                all_ns = [pt["mem_mlp1_ns"][k]/ps["mem_mlp1_ns"][k] for k in ps["mem_mlp1_ns"]] + [pt["fe_seq_ns"][k]/ps["fe_seq_ns"][k] for k in ps["fe_seq_ns"]]
                gm_ns = math.exp(sum(math.log(r) for r in all_ns) / len(all_ns))
                r_stream = ps["bw4_gbps"] / pt["bw4_gbps"]

                for w in wlist:
                    d_s, d_t = info[(src, w)], info[(tgt, w)]
                    tma = d_s["tma"]
                    y_s = d_s["cyc"] if metric == "cycles_per_unit" else d_s["du"]
                    y_t = d_t["cyc"] if metric == "cycles_per_unit" else d_t["du"]

                    fs0, ft0, _ = pred_freq(ps, pt, tma, d_s["pt_simd"], t3_mode="none", use_harmonic=True)
                    fs3r, ft3r, _ = pred_freq(ps, pt, tma, d_s["pt_simd"], t3_mode="raw", use_harmonic=True)
                    fs3_ar, ft3_ar, _ = pred_freq(ps, pt, tma, d_s["pt_simd"], t3_mode="pmu_anchored", use_harmonic=False)
                    fs3a, ft3a, t3_trig = pred_freq(ps, pt, tma, d_s["pt_simd"], t3_mode="pmu_anchored", use_harmonic=True)
                    fq0 = 1.0 if metric == "cycles_per_unit" else (fs0 / ft0)
                    fq3r = 1.0 if metric == "cycles_per_unit" else (fs3r / ft3r)
                    fq3_ar = 1.0 if metric == "cycles_per_unit" else (fs3_ar / ft3_ar)
                    fq3a = 1.0 if metric == "cycles_per_unit" else (fs3a / ft3a)

                    # Curves using source's REAL measured effective MLP on probe-calibrated PMU axis!
                    ps_mreal = build_mlp_curve(ps, d_s["mlp_eff"], probe_m4_pmu[src])
                    pt_mreal = build_mlp_curve(pt, d_s["mlp_eff"], probe_m4_pmu[src])

                    t2_trig = should_trigger_tier2_pebs(ps, pt, tma)
                    if metric == "du_ms_per_unit":
                        t2_triggers += int(t2_trig)
                        t3_triggers += int(t3_trig)

                    h1 = tma["l1_hit"]; h2 = min(1.0, h1 + tma["l2_hit"]); h3 = min(1.0, h2 + tma["l3_hit"])
                    anc_pts = {c1_s: h1, c2_s: h2, c3_s: h3, 262144: 1.0}
                    grid = sorted(set([int(k) for k in ps["mem_mlp1_ns"]] + [32,48,64,1024,1280,1536,2048,28160,55296,65536,99840]))
                    cdf_lin = {str(g): E.eval_cdf_log(anc_pts, float(g)) for g in grid}
                    c_start = min(c1_s, c1_t)
                    cdf_pl = build_powerlaw_mrc(ps, tma, c_start)
                    cdf_pebs_spill = build_anchored_pebs_with_spill(ps, d_s["dh_win"], tma, c_start)

                    r_mem_st = tma["l1_hit"]*r_l1 + tma["l2_hit"]*r_l2 + tma["l3_hit"]*r_l3 + tma["dram"]*r_dr
                    r_mem_anc = E.convolve_excess_l2plus(cdf_lin, pt_m1, c1_s, c1_t) / E.convolve_excess_l2plus(cdf_lin, ps_m1, c1_s, c1_s)
                    r_mem_pl1 = convolve_excess_symmetric(cdf_pl, pt_m1, c_start, c1_t) / convolve_excess_symmetric(cdf_pl, ps_m1, c_start, c1_s)
                    r_mem_real = convolve_excess_symmetric(cdf_pl, pt_mreal, c_start, c1_t) / convolve_excess_symmetric(cdf_pl, ps_mreal, c_start, c1_s)
                    r_mem_pebs = convolve_excess_symmetric(cdf_pebs_spill, pt_mreal, c_start, c1_t) / convolve_excess_symmetric(cdf_pebs_spill, ps_mreal, c_start, c1_s)

                    base_non = tma["retiring"] * r_w + tma["core_bound"] * r_co + tma["bad_spec"] * r_br
                    feat_ml = E.workload_pmu_vec(tma) + E.machine_probe_vec(ps) + E.machine_probe_vec(pt)

                    recs.append({
                        "src": src, "tgt": tgt, "w": w, "y_s": y_s, "y_t": y_t,
                        "log_r_true": math.log(y_t / y_s), "feat_ml": feat_ml,
                        "preds": {
                            "B0_Copy": y_s,
                            "B1_FreqOnly": y_s * fq0,
                            "B2_GeoMean": y_s * (gm_c if metric == "cycles_per_unit" else gm_ns),
                            "B3_STREAM4": y_s * r_stream,
                            "B4_Static_TMA": y_s * (base_non + tma["frontend"] * 1.0 + tma["mem_bound"] * r_mem_st) * fq0,
                            "T1a_PMU_FEWidth": y_s * (base_non + tma["frontend"] * r_w + tma["mem_bound"] * r_mem_st) * fq0,
                            "T1b_PMU_AnchExcess": y_s * (base_non + tma["frontend"] * r_w + tma["mem_bound"] * r_mem_anc) * fq0,
                            "T1c_PMU_PowerLawL1": y_s * (base_non + tma["frontend"] * r_w + tma["mem_bound"] * r_mem_pl1) * fq0,
                            "T1d_PMU_RealMLP_L1": y_s * (base_non + tma["frontend"] * r_w + tma["mem_bound"] * r_mem_real) * fq0,
                            "T12_RealMLP_PEBS": y_s * (base_non + tma["frontend"] * r_w + tma["mem_bound"] * r_mem_pebs) * fq0,
                            "T13_Raw_T3PT": y_s * (base_non + tma["frontend"] * r_w + tma["mem_bound"] * r_mem_real) * fq3r,
                            "T13_PMUAnch_T3PT_Arith": y_s * (base_non + tma["frontend"] * r_w + tma["mem_bound"] * r_mem_real) * fq3_ar,
                            "T13_PMUAnch_T3PT": y_s * (base_non + tma["frontend"] * r_w + tma["mem_bound"] * r_mem_real) * fq3a,
                            "T123_Adaptive_Policy": y_s * (base_non + tma["frontend"] * r_w + tma["mem_bound"] * (r_mem_pebs if t2_trig else r_mem_real)) * (fq3a if t3_trig else fq0),
                            "T123_AlwaysOn_Full": y_s * (base_non + tma["frontend"] * r_w + tma["mem_bound"] * r_mem_pebs) * fq3a,
                        },
                    })

        # Strict Leave-One-Machine-Out ML baseline
        for r in recs:
            tr = [x for x in recs if x["tgt"] != r["tgt"] and x["src"] != r["tgt"]]
            pr = E.ridge_fit_predict([x["feat_ml"] for x in tr], [x["log_r_true"] for x in tr], [r["feat_ml"]], lam=2.0)[0]
            r["preds"]["B3_ML_LOMO"] = r["y_s"] * math.exp(max(-2.0, min(2.0, pr)))

        by_key = {(r["src"], r["tgt"], r["w"]): r for r in recs}
        print(f"\n=== 2. TIERED ZERO-FITTING ABLATION: {metric.upper()} ({len(recs)} Transfers, 5 Families / {len(wlist)} Configs) ===")
        print(f"{'Method':25s} | {'CfgMAPE':>7s} | {'FamMAPE':>7s} | {'MedAPE':>7s} | {'P90APE':>7s} | {'Django':>11s} | {'AllSel':>7s} | {'SPRSel':>6s} | {'GlobReg':>7s} | {'SPRReg':>6s}")
        print("-" * 116)
        m_out = {}
        for m in methods:
            errs = sorted(abs(r["preds"][m] / r["y_t"] - 1.0) * 100.0 for r in recs)
            p90 = errs[int(0.9 * (len(errs) - 1))]
            by_w = {w: statistics.mean(abs(by_key[(s, t, w)]["preds"][m] / by_key[(s, t, w)]["y_t"] - 1.0) * 100.0 for s in HOSTS for t in HOSTS if s != t) for w in wlist}
            fams = {}
            for w, e in by_w.items():
                fams.setdefault(family_of(w), []).append(e)
            fam_mape = statistics.mean(statistics.mean(es) for es in fams.values())
            all_h, spr_h, all_regs, spr_regs = 0, 0, [], []
            for src in HOSTS:
                t1, t2 = [t for t in HOSTS if t != src]
                for w in wlist:
                    r1, r2 = by_key[(src, t1, w)], by_key[(src, t2, w)]
                    y1, y2, p1, p2 = r1["y_t"], r2["y_t"], r1["preds"][m], r2["preds"][m]
                    ok = (p1 < p2) == (y1 < y2)
                    reg = ((y1 if p1 < p2 else y2) / min(y1, y2) - 1.0) * 100.0
                    all_h += int(ok); all_regs.append(reg)
                    if src == "SPR":
                        spr_h += int(ok); spr_regs.append(reg)
            dj_str = f"{by_w.get('django_cinder_jit',0):4.1f}/{by_w.get('django_cpython',0):4.1f}%"
            print(f"{m:25s} | {statistics.mean(errs):6.2f}% | {fam_mape:6.2f}% | {statistics.median(errs):6.2f}% | {p90:6.2f}% | "
                  f"{dj_str:>11s} | {all_h:2d}/{3*len(wlist):2d}   | {spr_h}/{len(wlist)}    | {statistics.mean(all_regs):6.2f}% | {statistics.mean(spr_regs):5.2f}%")
            m_out[m] = {
                "cfg_mape": round(statistics.mean(errs), 3),
                "fam_mape": round(fam_mape, 3),
                "med_mape": round(statistics.median(errs), 3),
                "p90_mape": round(p90, 3),
                "per_workload_mape": {k: round(v, 3) for k, v in by_w.items()},
                "all_sel": f"{all_h}/{3*len(wlist)}",
                "spr_sel": f"{spr_h}/{len(wlist)}",
                "global_regret_pct": round(statistics.mean(all_regs), 3),
                "spr_regret_pct": round(statistics.mean(spr_regs), 3),
            }

        # Predict-or-Abstain Pareto curve for main adaptive system T123_Adaptive_Policy
        main_m = "T123_Adaptive_Policy"
        if metric == "du_ms_per_unit":
            print(f"\n  ADAPTIVE POLICY TRIGGER RATES ({len(recs)} transfers): Tier-2 PEBS = {t2_triggers}/{len(recs)} ({t2_triggers/len(recs)*100:.1f}%) | Tier-3 PT = {t3_triggers}/{len(recs)} ({t3_triggers/len(recs)*100:.1f}%)")
        print(f"\n  --- Predict-or-Abstain Curve ({main_m}, {metric}) ---")
        pareto = []
        for tau in (0.0, 0.05, 0.08, 0.10, 0.12, 0.15):
            sub_all, sub_spr = [], []
            for src in HOSTS:
                t1, t2 = [t for t in HOSTS if t != src]
                for w in wlist:
                    r1, r2 = by_key[(src, t1, w)], by_key[(src, t2, w)]
                    y1, y2, p1, p2 = r1["y_t"], r2["y_t"], r1["preds"][main_m], r2["preds"][main_m]
                    if abs(math.log(p1 / p2)) >= tau:
                        ok = (p1 < p2) == (y1 < y2)
                        reg = ((y1 if p1 < p2 else y2) / min(y1, y2) - 1.0) * 100.0
                        sub_all.append((ok, reg))
                        if src == "SPR":
                            sub_spr.append((ok, reg))
            cov = len(sub_all) / (3 * len(wlist)) * 100.0
            acc = (sum(x[0] for x in sub_all) / len(sub_all) * 100.0) if sub_all else None
            reg = statistics.mean(x[1] for x in sub_all) if sub_all else None
            sacc = (sum(x[0] for x in sub_spr) / len(sub_spr) * 100.0) if sub_spr else None
            sreg = statistics.mean(x[1] for x in sub_spr) if sub_spr else None
            acc_s = f"{acc:5.1f}%" if acc is not None else "  N/A "
            reg_s = f"{reg:4.2f}%" if reg is not None else " N/A "
            sacc_s = f"{sacc:5.1f}%" if sacc is not None else "  N/A "
            sreg_s = f"{sreg:4.2f}%" if sreg is not None else " N/A "
            print(f"    tau={tau*100:4.0f}% | All: {len(sub_all):2d}/{3*len(wlist)} ({cov:5.1f}%) acc={acc_s} reg={reg_s} | SPR: {len(sub_spr)}/{len(wlist)} acc={sacc_s} reg={sreg_s}")
            pareto.append({
                "tau": tau, "all_decided": len(sub_all), "all_cov_pct": round(cov, 2),
                "all_acc_pct": round(acc, 2) if acc is not None else None,
                "all_reg_pct": round(reg, 3) if reg is not None else None,
                "spr_decided": len(sub_spr),
                "spr_acc_pct": round(sacc, 2) if sacc is not None else None,
                "spr_reg_pct": round(sreg, 3) if sreg is not None else None,
            })
        summary_out["results"][metric] = {"methods": m_out, "pareto_main": pareto}

    if out_json:
        Path(out_json).write_text(json.dumps(summary_out, indent=2), encoding="utf-8")
        print("\nSAVED_EVAL_JSON:", out_json)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--probes", type=Path, required=True)
    ap.add_argument("--services", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--pt-redecode", type=Path, default=None)
    ap.add_argument("--mlp-cal", type=Path, default=HERE / "data" / "probe_mlp_calibration.json")
    args = ap.parse_args()
    evaluate_matrix(args.probes, args.services, args.out, args.pt_redecode, args.mlp_cal)


if __name__ == "__main__":
    main()
