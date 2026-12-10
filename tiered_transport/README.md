# PAIR-System — Tiered On-Demand Profiling & Mechanistic Cross-Machine Transport

Pre-deployment cross-machine CPU performance projection (`cycles/unit` & `D_u` ms/unit) under **single-source, zero-trial, zero-business-fitting** constraints.

## Verified Results Summary (3-Gen Intel Dev Fleet: SKX / ICX / SPR)

| Evaluation Set | Transfers | Zero-Tuning `cycles/unit` MAPE | Zero-Tuning `D_u` MAPE | Multi-Host Selection / Guardrail |
| :--- | ---: | ---: | ---: | :--- |
| **Core `pubv3` (5 families / 7 configs)** | 42 | **5.85%** (`Fam 6.31%`) | **7.73%** (`Fam 8.43%`) | `cycles` `19/21` (`0.57%` reg); `D_u` `τ=10%` `85.7%` cov / `94.4%` acc / `0.17%` reg |
| **Unseen DCPerf Blind Set (`SparkBench` + `TaoBench`)** | 12 | **4.62%** (`4.33%` / `4.90%`) | **11.13%** (`6.06%` / `16.21%`*) | `cycles` `SPR 2/2`, `τ=5%` `100%` acc / `0.00%` reg |
| **Complete Meta DCPerf 6/6 + LangChain Agent (7 families / 9 configs)** | 54 | **5.58%** (`Fam 5.82%`, all 9 configs `2.15%–8.19%`) | **8.49%** (`Med 7.46%`, beats `AlwaysOn 9.00%`) | `cycles` `24/27`, **`SPR 9/9 (100%)`**, `τ=5%` `100%` acc; `D_u` `τ=15%` `100%` acc |

*\*Note on `TaoBench` `D_u`: Even with `--pipeline=32`, loopback TCP kernel time (`D_k`) is ~50% of total CPU, exposing a ~15%–20% Linux `cgroup v2 (cpu.stat)` vs `cgroup v1 (cpuacct)` user/sys boundary skew between SPR/SKX and ICX. Hardware `:u` `cycles/unit` is immune and achieves **4.90%** zero-tuning accuracy.*

### Physical Boundary & Overhead Verification
- **Strict alternating ABA overhead**: Tier-1 PMU `+1.66%` wall (`-0.29%` `D_u`), Tier-3 Short PT `+3.28%` wall (`+0.93%` `D_u`), always-on Tier-2 PEBS **`+16.43%` wall** (`+0.77%` `D_u`). Adaptive policy saves 100% of PEBS overhead on smooth services while strictly beating always-on (`7.73%` vs `8.27%` on 42 transfers; `8.49%` vs `9.00%` on 54 transfers).
- **SKX Hardware Intel CAT `24 MiB = 4 × 6.0 MiB` slow phase shift**: Windowed Dual-PEBS recovers `5,948 KiB` (`96.8%` exact vs `6,144 KiB`), reducing direct L3 miss curve MAE to **`6.77 pp`** vs Global PEBS `21.80 pp` (`3.2×`) and Constant-0-Miss `26.29 pp`.
- **Open-Loop Async FeedSim `1–12 QPS` saturation guardrail**: Using ONLY frozen `2 QPS` source telemetry, flags target saturation (`u_tot > 70%`) at **`83.3%` precision & recall** across all 42 `(QPS, direction)` pairs (`6/6` at 12 QPS under `probes_5axis_v2`).

---

## Quickstart (Reproduce Locally in 2 Seconds)

```bash
# 1. Run self-tests (causal PT unit tests + bit-exact 54-transfer reproduction + blind predictor smoke test)
python3 tiered_transport/tests/test_tiered_transport.py

# 2. Reproduce full 54-direction DCPerf 6/6 + Agent zero-tuning ablation
python3 tiered_transport/model/evaluate_tiered_paper.py \
  --probes tiered_transport/reference_results/probes_5axis_v2 \
  --services tiered_transport/reference_results/pubv3_dcperf6of6_9cfg
```

## Quickstart on a New Unseen Cloud Host (EMR / GNR / AMD)

See [docs/HANDOFF_BLIND_TEST.md](docs/HANDOFF_BLIND_TEST.md) for the complete pre-registered blind-test checklist.

```bash
# Step 1: On the new host (e.g., EMR / GNR / AMD), run the ~20s workload-agnostic probe
python3 tiered_transport/probes/run_probe_local.py --arch EMR --out EMR_probe.json

# Step 2: BEFORE running any workload on the new host, generate & freeze zero-tuning blind predictions
python3 tiered_transport/model/predict_new_host.py \
  --target-probe EMR_probe.json \
  --out EMR_blind_predictions_frozen.json

# Step 3: After collecting ground-truth DCPerf services on EMR, evaluate strictly against frozen predictions
python3 tiered_transport/model/predict_new_host.py \
  --target-probe EMR_probe.json \
  --target-services EMR_services.json \
  --out EMR_blind_eval.json
```

## Directory Map

| Path | Description |
| :--- | :--- |
| `probes/probes_5axis_v2.c` | Disjoint 1/2/4/8-chain memory cliff (`16 KiB`–`256 MiB` true DRAM), FIFO-ROI PMU, non-aliased `4 KiB` frontend width, branch mispredict penalty, 4-core INT/AVX2/AVX-512 freq, STREAM4, atomic ping-pong |
| `probes/run_probe_local.py` | Standalone local runner for any x86-64 Linux host (auto NUMA selection, graceful VM/AMD PMU handling) |
| `collector/` | Zero-multiplexing 4-Pass PMU + Dual-PEBS + causal `hold_state_shares()` PT collectors (`pubv3`, `TaoBench`/`SparkBench`, SKX CAT v3, FeedSim QPS v2) |
| `model/evaluate_tiered_paper.py` | Frozen zero-tuning mechanistic bottleneck transport model & ablation evaluator |
| `model/predict_new_host.py` | Pre-registered unseen-host blind predictor & post-hoc blind evaluator |
| `reference_results/` | Compact verified JSON snapshots (`probes_5axis_v2`, 9-config DCPerf 6/6 + Agent, summaries, SHA-256 manifest) |
| `docs/HANDOFF_BLIND_TEST.md` | Full technical handoff and EMR/GNR/AMD blind-test protocol |
| `tests/test_tiered_transport.py` | Automated regression & unit test suite |
