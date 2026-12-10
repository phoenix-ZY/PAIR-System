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
| `collection/` | Whole-run adaptive PT collection, asynchronous phase previews, cycle-label validation and historical debugger-controlled ROI collectors. |
| `native/` | Ordered trace export, cycle accounting, operand/dependency replay and S/Z block summaries. |
| `probes/` | Fixed execution, memory, FP64 and FP32 probe generators, run protocols, and conditional response bank builder. |
| `src/pair_system/` | Frozen feature aggregation, NumPy Ridge/MLP and program-held-out single-host evaluation. |
| `diagnostics/` | Branch/cache scenarios and selective store-to-load dependencies. Candidates are not yet part of S306/Z264. |
| `schemas/` | Versioned feature names, channels and formula descriptions. |
| `environments/` | Measured SPR direct requirements and a three-host migration template. No credentials or IP addresses. |
| `provenance/` | Original local source names and hashes. Experimental data remain outside Git. |
| `tiered_transport/` | Zero-fitting tiered on-demand cross-machine performance projection (5-axis v2 probes, 4-Pass zero-multiplexing PMU + Dual-PEBS + causal Short PT, DCPerf 6/6 + Agent 54-transfer reference results, and unseen-host blind predictor). |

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

For a complete SPEC suite, use the serial sequence adapter. The plan contains one
entry per benchmark, and **all** invocations in each registered catalog are run:

```sh
"$PY" collection/spec_suite.py --plan /data/spec43-plan.json \
  --output /data/new-suite --build /data/build --pmu-library /data/build/pmu_branch.so \
  --measurement-lock /data/measurement.lock
```

`--preflight-only` checks every invocation against official runsetup and records a
storage estimate without running a workload. `spec_sequence.py` copies a verified
input tree separately for baseline and adaptive execution, runs the official calls
in order, and executes the complete `compare.cmd` only after the last call. This
preserves x264 pass-1 statistics and SPEC's overwritten-frame validation semantics.
Every input keeps its own PT data and identity. Earlier calls remain unvalidated
until the whole sequence passes. Generated x264 dependency files are hashed.

`suite.json` records program status; `programs/<id>/<baseline|adaptive>/sequence.json`
records individual calls; `invocations/case-XX/` contains each call's `spec-run.json`
and, for measured calls, `capture/`. Full decode and representative export follow
each validated program. Measurements and full decoding share the measurement lock.
Completed stages can resume only under the same source, native, catalog, official
command and parameter contract. Failed/partial results remain in place; failed
programs are reported and skipped on resume, so repair attempts use fresh outputs.

The suite defaults to a configurable 24-hour limit **per invocation**, 2 GiB of raw
PT per invocation and a 100 GiB free-space reserve. Runtime limits are incomplete
executions. A resource floor, based on baseline duration and recent trace sizes,
can increase the sampling interval beyond the novelty policy's nominal ceiling to
spread the remaining byte budget across the run. Actual intervals and the floor
are recorded. A hard cap or space reserve stops sampling but lets the program exit;
those inputs, and inputs with no eligible representatives, require follow-up and
are not reported as fully accepted. The storage estimate includes input copies and
three times the raw budget for indices/analysis; it is not a bound on program output.
Automatic staggered short-input repeats remain a feature of the pilot campaign;
the suite marks insufficient short-input yield for follow-up.

The full-run SPEC pilot uses the existing licensed input catalog. It runs each reference input to natural completion, verifies its official output, and retains an uninstrumented baseline. A preparation helper waits before executing the application so that PT and PMU can be attached first. The application is neither debugged nor stopped during its execution. A two-hour safety limit produces an explicit incomplete run; it is configurable.

```sh
"$PY" collection/spec_campaign.py --plan /data/pilot-plan.json \
  --output /data/new-campaign --build /data/build --pmu-library /data/build/pmu_branch.so \
  --measurement-lock /data/measurement.lock
```

The plan is a JSON list such as `[{"id":"511.povray_r","catalog":"/data/catalog/511.povray_r.json"}]`. Catalogs identify binary/input hashes, an input instance, and SPEC's prepared command and comparison files. The pilot wrapper accepts single-invocation catalogs; multi-invocation entries use `spec_suite.py` above. One invocation's output is never treated as a completed multi-input benchmark.

The campaign serializes measurements and full offline extraction through the same lock. It resumes completed stages only after checking catalog identity and output validation. An unfinished run is retained and requires a new run ID. `--stage capture` performs the matched runs; `--stage analyze` processes already completed runs. `spec_collect.py` exposes the individual baseline/adaptive/fixed run. A complete target execution still contains periodically sampled PT intervals, not a continuous trace of every instruction.

During execution, each closed trace file is independently decoded by a worker using `--itrace=i1024ibxe`. The weighted 64-byte code-region histogram provides feedback, not cycle supervision. A new distribution or a return to a different known phase halves the nominal interval; three stable observations begin increasing it. The interval is bounded by 50 ms and `min(5 s, max(0.1 s, baseline_runtime/50))`, with 20% jitter. Two workers and four outstanding previews bound the queue. Rotation and queue delays can make the actual interval longer; both scheduled and observed times are retained. A raw-byte cap stops sampling while allowing the application to finish, and marks the coverage limitation. Full extraction also compares preview histograms with the full instruction histograms; preview fidelity is measured separately from label quality.

The first eight intervals calibrate requested bursts of 0.25, 0.5, 1, and 2.5 ms twice. The policy increases the burst when instruction yield is insufficient or the PT/PMU boundary bracket is too broad. Requested burst duration is the sleep inside the gate, not an exact hardware interval. Whole-burst PT instructions/cycles must pass the inner/outer PMU consistency check. Training candidates additionally require a bracket width at most 25% of its midpoint. These are research acceptance parameters, not a claim of 25% label error or negligible measurement perturbation.

Runs expected to finish within two seconds skip calibration and start with 2.5 ms gates and a 50 ms nominal interval. This cannot guarantee feedback before exit. The campaign adds two identical-input repeats whose first captures are delayed by 25% and 60% of the baseline duration. They share the same baseline and remain correlated observations of the same input. `--initial-delay` exposes that control for individual runs. The actual number of gates, rotation delay and label yield must be checked for short workloads.

Startup is retained and tagged. The current default marks windows before `min(2 s, 5% of measured runtime)` and selects post-startup representatives where available. `spec_collect.py --warmup-limit` and `--warmup-fraction` change these values. This convention does not detect physically warmed caches. The summary includes alternative startup cut counts. Full `i1i` decoding constructs cycle-aligned blocks of at least 4,096 instructions, grouped into 32-block windows. The campaign exports up to three eligible representatives per code group from separated capture times; selection uses time and code distribution only. Each exported block's instructions and cycles are checked again against the original trace. `selected/labels.npz` carries window-level `startup` and `training_eligible` flags; `owner` maps each block to its window. The full candidate population remains available.

Each run retains raw traces, input/binary provenance, executable maps, PMU brackets, feedback decisions, failures, official validation, and timing coverage. `summary.json` reports quality, burst calibration, startup sensitivity, code groups, exported labels, and the single-pair runtime difference. Single-pair timing is exploratory and does not estimate a stable overhead distribution. Neighboring windows remain correlated; the dataset split must keep the same program family and all its Rate/Speed/input variants together.

Candidate ages use the controller's monotonic A/D time bracket. Decoded PT timestamps stay in their own clock domain and are never subtracted directly from the controller launch time. Gates crossing the startup boundary are conservatively marked as startup. `samples.jsonl` records per-export family/input provenance, timing bounds, eligibility and a globally scoped sample ID (run hash plus local window ID).

Adaptive sampling favors changing phases. Cluster/window counts describe the collected observations, not fractions of whole-program execution time. Do not estimate whole-run CPI with their unweighted mean. A bounded exploration interval also cannot guarantee discovery of every short phase, and identical code distributions can conceal different memory state. The retained schedule, repeated observations and full candidate set support subsequent coverage and weighting studies.

The previous time-limited entry point remains available for diagnostic replication:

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
