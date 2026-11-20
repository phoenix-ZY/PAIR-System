# PAIR-System

CPU performance modeling from finite software observations and reusable, measured hardware responses. This repository is the implementation home for the new system work. ArchLens, colocation-bench-suite (CBS), and Intel_PT_Trace_Processing remain separate historical upstream repositories.

Current development uses **one Sapphire Rapids machine**. This import preserves the S306/Z264 research baseline and exposes its core code through explicit paths. Existing measurements do **not** establish a stable cross-machine advantage. Branch/address/dependency candidates remain diagnostic components, not a validated full CPU simulator.

## Method and boundaries

1. Observe a bounded, single-thread, user-mode instruction range. Preserve instruction order, operand forms, control flow, partial dependencies and supported address relationships.
2. Measure a fixed set of response probes independently of the target application. Record code, conditions, units, validity and coverage.
3. Compute `Z = Phi(S, H)`, then predict from `S + Z`. Raw hardware vectors, machine IDs, application CPI, and target PMU measurements are excluded from the main predictor inputs.
4. Validate events and labels before combining mechanisms. Whole-gate PMU labels cannot supervise a truncated PT prefix. Missing state and unsupported conditions remain explicit.

The S306 baseline includes a fixed-budget **source-side PEBS address summary**. These observations can depend on source execution; they are not claimed to be a perfectly architecture-invariant program representation. S/Z dimensions describe the frozen baseline, not a requirement for all future versions.

## Repository map

| Directory | Purpose and status |
|---|---|
| `collection/` | Imported debugger-controlled SPEC ROI collector, resident perf control and PMU bindings. Intrusive development protocol; not a production collection agent. |
| `native/` | Ordered trace export, cycle accounting, operand/dependency replay and S/Z block summaries. |
| `probes/` | Fixed execution, memory, FP64 and FP32 probe generators, run protocols, and conditional response bank builder. |
| `src/pair_system/` | Frozen feature aggregation, NumPy Ridge/MLP and program-held-out single-host evaluation. |
| `diagnostics/` | Branch/cache scenarios and selective store-to-load dependencies. Candidates are not yet part of S306/Z264. |
| `schemas/` | Versioned feature names, channels and formula descriptions. |
| `environments/` | Measured SPR direct requirements and a three-host migration template. No credentials or IP addresses. |
| `provenance/` | Original local source names and hashes. Experimental data remain outside Git. |

## Python environment

Use an explicit isolated interpreter. On the current SPR development host it is `/home/huangtianhao/myenv10/bin/python`. Avoid bare `python3` and `sudo pip`. Run `tools/check_environment.py` before a new run and retain its output with the run.

```sh
PY=/home/huangtianhao/myenv10/bin/python
export PYTHONPATH="$PWD/src"
export OPENBLAS_NUM_THREADS=1
"$PY" tools/check_environment.py
"$PY" -m unittest discover -s tests -v
"$PY" tools/build_native.py --output build
```

The current learner only requires NumPy. The SPR requirements file records direct analysis/tool dependencies; it is not a complete transitive lock. Do not copy a venv directory between machines. Use a separate environment on each destination, validate package imports, and build native code there. Container image digest and mount/input hashes belong in each workload manifest. Containers share the host kernel; `perf`, PT capabilities and PMU permissions require separate host acceptance.

## Reproduce the frozen single-host baseline

Obtain the existing `cross_features_full.json` and `work_pair_audit.json` from the local November 11 experiment archive. No raw trace, licensed benchmark or result table is shipped in this repository.

```sh
"$PY" -m pair_system.cli evaluate \
  --features /data/run/cross_features_full.json \
  --audit /data/run/work_pair_audit.json \
  --host SPR --output runs/new-run/evaluation.json
```

The default is SPR and leave-one-program-out evaluation. The imported audit retains only its accepted aligned ranges (`paired_valid`), so this command reproduces the historical accepted subset; it does not independently revalidate traces. Training-only imputation/normalization and fixed hyperparameters are retained. Output paths must be new. A same-run random split is not an accepted generalization test.

To rebuild features from existing replay CSV files:

```sh
"$PY" -m pair_system.features --data-dir /data/frozen-run \
  --sources GPUA6000 --output runs/new-features.json
```

The data directory contains `hardware_banks_full.json`, `work_pair_audit.json`, `replay_data_full/<source>/<sample>/` and `<source>/aligned/<directory>/{manifest.json,pebs.txt}`. Capture paths are resolved from the supplied root, ignoring stale absolute paths in historical manifests. Current frozen replay inputs contain SPR/ICX/SKX/neutral responses; missing files are not synthesized.

## New measurement and native interfaces

The continuous-run pilot starts one single-thread process and periodically enables PT while the process executes normally. It records PMU snapshots before and after each control command. The inner and outer count differences bound the asynchronous capture interval. Source, mapping and input metadata accompany each burst. Run it with an isolated working directory and an explicit time budget:

```sh
"$PY" collection/free_running.py --cwd /data/work --output /data/new-run \
  --pmu-library /data/pmu_branch.so --duration 60 --interval 3 --burst .0025 \
  -- /path/to/benchmark arguments
"$PY" collection/discover_phases.py --run /data/new-run --plugin build/stream_windows.so
"$PY" collection/export_representatives.py --run /data/new-run --plugin build/export_ranges.so
```

The selector scans the complete trace, forms non-overlapping 32-block windows at actual cycle updates, and clusters normalized 64-byte code-region frequencies by total variation distance. The default threshold is 0.30. Each cluster retains its first member, membership and count distribution. Code offsets are normalized using executable mappings. Symbols and CPI can explain the selected groups afterward. Library-dominated windows remain eligible. Near neighbors from one execution stay in the same family-level evaluation split.

Every decode checks the physical AUX records. For the observed perf file-rotation index defect, `reindex_aux.py` builds a derived index and verifies byte-for-byte preservation of the data body and all other original metadata. Original trace files and repair evidence are retained. Whole-burst PT counts must lie within the PMU bounds with a 2% tolerance, with the bounds' width reported separately. This quality check supports local cycle labels; acquisition overhead requires its own matched-run measurement. A time-limited pilot covers the observed prefix. `run.json` records early attachment gaps, exit reason and the sampling schedule.

All new measurements require a fresh run directory, workload manifest and explicit protocol. Do not reuse a historical run root.

```sh
"$PY" tools/build_probes.py --run-dir /data/new-probes
PAIR_RUN_DIR=/data/new-probes "$PY" probes/run_hardware.py
PAIR_RUN_DIR=/data/new-probes "$PY" probes/run_sp.py
```

The probe runners require the necessary PMU access. The `core` generator produces a large assembly file at build time; generated assembly and binaries stay out of Git. Quality filters check counter scheduling, instructions, checksums, faults and context switches. Record failed points as well as accepted ones. `build_banks.py --data-dir ... --output-dir ... --hosts SPR` consumes per-host hardware measurement records plus cache topology; its output directory must not already exist.

The experimental SPEC collector requires a completed `plan.json` (see `configs/spec-plan.example.json`), local licensed inputs and locally prepared executables under `PAIR_RUN_DIR/portable_small/`. Start explicitly with:

```sh
PAIR_RUN_DIR=/data/new-capture PAIR_SPEC_ROOT=/licensed/spec \
  "$PY" collection/collect_v5.py pilot
```

Cycle-label runs record Intel PT with PEBS disabled by default. To collect the optional source address summary in a separate run, set `"pebs_enabled": true` in its plan. Each manifest records the mode. PT-only runs produce an empty `pebs.txt` for feature-reader compatibility.

The collector controls only the processes it starts. Debugger anchors, CPU/SMT observations and stopping/PMU plateaus are development checks.

`build/replay_full codes.tsv ips.bin output_prefix bank.tsv start end` replays the half-open ISA range `[start,end)` and writes block CSVs plus an account report. `native/export_trace.cpp` and `account.cpp` are perf dlfilters. AUX index integrity, loss and count alignment must be audited before accepting their output. The optional IPT recovery backend is pinned in `upstream.lock.json`; synthetic recovered addresses must not be treated as observed addresses. No live dependency on a sibling legacy checkout is required by the core build/evaluation commands.

## Implementation status

The migration checks numerical equality with frozen source outputs and builds native tools on SPR in `myenv10`. It does not establish new prediction accuracy, production overhead, exact address reconstruction, full hardware overlap, or cross-machine generalization. Longer-window composition, production/DCPerf adapters and a unified acceptance pipeline remain research work. Keep those extensions separate from the preserved baseline until independently checked.
