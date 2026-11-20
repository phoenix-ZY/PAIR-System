"""Resume a serial SPEC pilot: whole-run baseline, adaptive capture, decode, export."""
import argparse
from collections import Counter
import fcntl
import json
from pathlib import Path
import subprocess
import sys

import numpy as np

from discover_phases import read_json, mappings, normalized_signature
from free_running import write_json
from resident_capture_v3 import sha


def quantiles(values):
    return np.quantile(values, [0, .5, .9, 1]).tolist() if values else []


def run_stage(command, log):
    with log.open("a") as target:
        target.write(json.dumps(command) + "\n")
        target.flush()
        subprocess.run(command, stdout=target, stderr=subprocess.STDOUT, check=True,
                       cwd=Path(__file__).resolve().parents[1])


def completed(directory, catalog):
    record = directory / "spec-run.json"
    if not record.exists():
        if directory.exists():
            raise ValueError(f"Partial output retained at {directory}; use a fresh run root")
        return None
    result = read_json(record)
    if (result["status"] != "completed" or not result.get("validation", {}).get("passed")
            or result["catalog_sha256"] != sha(catalog)):
        raise ValueError(f"Unfinished, failed, or mismatched run retained at {directory}")
    return result


def summarize(root, baseline, measured):
    capture = root / "capture"
    run = read_json(capture / "run.json")
    analysis = read_json(capture / "analysis/summary.json")
    quality = {r["directory"]:r for r in read_json(capture / "analysis/bursts.json")}
    groups = read_json(capture / "analysis/representatives.json")
    export = read_json(capture / "selected/manifest.json")
    selection = read_json(capture / "selected/selection.json")
    rows = run["bursts"]
    calibration = {}
    previews, outer_durations, fidelity = [], [], []
    for row in rows:
        directory = capture / row["directory"]
        if row["status"] != "recorded":
            continue
        burst = read_json(directory / "burst.json")
        q = quality.get(row["directory"], {})
        width = max(burst["bounds"]["relative_width"].values())
        inner = (burst["C"]["call_before_ns"] - burst["B"]["call_after_ns"]) / 1e9
        outer = (burst["D"]["call_after_ns"] - burst["A"]["call_before_ns"]) / 1e9
        outer_durations.append(outer)
        key = str(burst["requested_seconds"])
        group = calibration.setdefault(key, dict(n=0, accepted=0, eligible=0,
                                                 widths=[], inner_s=[], outer_s=[]))
        group["n"] += 1
        group["accepted"] += q.get("status") == "accepted"
        group["eligible"] += q.get("status") == "accepted" and width <= run["pmu_width_limit"]
        group["widths"].append(width)
        group["inner_s"].append(inner)
        group["outer_s"].append(outer)
        if (directory / "preview.json").exists():
            preview=read_json(directory / "preview.json")
            previews.append(preview)
            if q.get("status")=="accepted" and preview["status"]=="accepted":
                histogram=Counter()
                instructions=0
                for line in (directory/"stream.windows.jsonl").open():
                    window=json.loads(line)
                    instructions+=window["instructions"]
                    for address,count in window["code64"]:
                        histogram[address]+=count
                if instructions:
                    signature,_,_=normalized_signature(dict(code64=list(histogram.items()),instructions=instructions),
                                                       mappings(directory/"maps.txt"),run["command"][0])
                    total=sum(signature.values())
                    if total:
                        distance=1-sum(min(v/total,preview["signature"].get(k,0)) for k,v in signature.items())
                        fidelity.append(dict(burst=directory.name,tv=distance,
                                             full_window_fraction=instructions/q["counts"]["instructions"]))
    for group in calibration.values():
        for key in ["widths", "inner_s", "outer_s"]:
            group[key + "_min_median_p90_max"] = quantiles(group.pop(key))
    write_json(root/"preview-fidelity.json",fidelity)
    ages = [r["age_s"] for r in rows if r["status"] == "recorded"]
    intervals = np.diff(ages).tolist()
    candidates = [json.loads(line) for line in (capture / "analysis/candidates.jsonl").read_text().splitlines()]
    if any(r["age_s"] < -.01 or r["age_s"] > run["runtime_s"] + .01 for r in candidates):
        raise ValueError("PT window timestamps do not match the launch clock")
    report = dict(program=measured["program"], family=measured["family"],
                  input_instance=measured["case"].get("instance"), size=measured["case"]["size"],
                  baseline_runtime_s=baseline["runtime_s"], capture_runtime_s=measured["runtime_s"],
                  runtime_difference_percent=100*(measured["runtime_s"]/baseline["runtime_s"]-1),
                  runtime_comparison_repetitions=1, official_validation=True,
                  first_ready_age_s=run.get("first_ready_age_s"), first_capture_age_s=ages[0] if ages else None,
                  last_capture_age_s=ages[-1] if ages else None,
                  final_gap_s=run["runtime_s"]-ages[-1] if ages else run["runtime_s"],
                  actual_gap_min_median_p90_max=quantiles(intervals),
                  requested_interval_min_median_p90_max=quantiles([r["scheduled_interval_s"] for r in rows if r["status"]=="recorded"]),
                  pending_max=max((r.get("pending",0) for r in rows),default=0),
                  raw_bytes=run.get("raw_bytes",0),
                  trace_outer_time_fraction=sum(outer_durations)/run["runtime_s"],
                  sampling_stopped_reason=run.get("sampling_stopped_reason"),
                  preview_status=dict(Counter(r["status"] for r in previews)),
                  preview_latency_min_median_p90_max=quantiles([r["processing_s"] for r in previews]),
                  preview_full_tv_min_median_p90_max=quantiles([r["tv"] for r in fidelity if r["full_window_fraction"]>=.95]),
                  preview_full_comparisons=sum(r["full_window_fraction"]>=.95 for r in fidelity),
                  feedback_reasons=dict(Counter(r["reason"] for r in run["decisions"])),
                  calibration=calibration, analysis=analysis,
                  rejected_reasons=dict(Counter(r.get("error") for r in quality.values() if r["status"]!="accepted")),
                  startup_seconds=run["warmup_seconds"],
                  startup_windows=sum(r["startup"] for r in candidates),
                  training_eligible_windows=sum(not r["startup"] and r["label_eligible"] for r in candidates),
                  selected_windows=export["windows"], selected_blocks=export["blocks"],
                  selected_eligible_windows=sum(g["training_eligible"] for g in selection),
                  eligible_groups=sum(g["training_eligible"] for g in groups),
                  startup_cut_sensitivity={str(s):sum(r["age_s"]<min(s,.05*run["runtime_s"]) for r in candidates) for s in [0,1,2,5]},
                  all_candidates_sha256=sha(capture / "analysis/candidates.jsonl"),
                  selected_manifest_sha256=sha(capture / "selected/manifest.json"))
    write_json(root / "summary.json", report)
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--build",type=Path,required=True)
    parser.add_argument("--pmu-library",type=Path,required=True)
    parser.add_argument("--measurement-lock",type=Path,required=True)
    parser.add_argument("--max-seconds",type=float,default=7200)
    parser.add_argument("--stage",choices=["all","capture","analyze"],default="all")
    args=parser.parse_args()
    args.output=args.output.resolve()
    args.output.mkdir(parents=True,exist_ok=True)
    entries=read_json(args.plan)
    state=dict(plan_sha256=sha(args.plan), source_sha256=sha(__file__), stage=args.stage,
               status="running", entries=[])
    source=Path(__file__).resolve().parent
    try:
        for entry in entries:
            name=entry["id"]
            if Path(name).name!=name or name in (".",".."):
                raise ValueError("Run ID must be a single directory name")
            catalog=Path(entry["catalog"]).resolve(strict=True)
            if len(read_json(catalog)["cases"])!=1:
                raise ValueError(f"Multi-invocation adapter still required: {catalog}")
            baseline=None
            for mode in ["baseline","adaptive"]:
                run_name=entry.get("baseline_id",name) if mode=="baseline" else name
                directory=args.output/f"{mode}-{run_name}"
                result=completed(directory,catalog)
                if result is None:
                    if args.stage=="analyze":
                        raise ValueError(f"Missing completed run: {directory}")
                    command=[sys.executable,str(source/"spec_collect.py"),"--catalog",str(catalog),
                             "--output",str(directory),"--mode",mode,"--build",str(args.build.resolve()),
                             "--pmu-library",str(args.pmu_library.resolve()),"--measurement-lock",str(args.measurement_lock.resolve()),
                             "--max-seconds",str(args.max_seconds)]
                    if baseline:
                        command += ["--expected-seconds",str(baseline["runtime_s"]),
                                    "--initial-delay",str(entry.get("initial_delay",0.))]
                    run_stage(command,args.output/f"{mode}-{name}.log")
                    result=completed(directory,catalog)
                if mode=="baseline":
                    baseline=result
                else:
                    measured=result
            if baseline["runtime_s"]<2 and not entry.get("baseline_id"):
                # Feedback cannot generally arrive during a sub-second execution.
                # Repeat the identical input at two predeclared offsets; keep them
                # correlated and linked to the same baseline and program family.
                for ordinal,fraction in enumerate([.25,.60],start=1):
                    entries.append(dict(entry,id=name+f"-repeat{ordinal}",baseline_id=name,
                                        initial_delay=baseline["runtime_s"]*fraction))
            row=dict(id=name,baseline_id=entry.get("baseline_id",name),
                     baseline_runtime_s=baseline["runtime_s"],capture_runtime_s=measured["runtime_s"])
            state["entries"].append(row)
            write_json(args.output/"campaign.json",state)
        if args.stage!="capture":
            with args.measurement_lock.open("a") as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                for entry,row in zip(entries,state["entries"]):
                    name=entry["id"]
                    root=args.output/f"adaptive-{name}"
                    capture=root/"capture"
                    for script,plugin,artifact in [("discover_phases.py","stream_windows.so","analysis/summary.json"),
                                                   ("export_representatives.py","export_ranges.so","selected/manifest.json")]:
                        saved=capture/artifact
                        if saved.exists():
                            metadata=read_json(saved)
                            recorded_run=metadata.get("source_run_sha256",metadata.get("run_sha256"))
                            if (recorded_run!=sha(capture/"run.json") or metadata["plugin_sha256"]!=sha(args.build/plugin)
                                    or metadata["source_sha256"]!=sha(source/script)):
                                raise ValueError(f"Changed inputs or decoder for {saved}; retain the old analysis and use new output names")
                            for filename,digest in metadata.get("files",{}).items():
                                if sha(saved.parent/filename)!=digest:
                                    raise ValueError(f"Export artifact hash mismatch: {filename}")
                        else:
                            command=[sys.executable,str(source/script),"--run",str(capture),
                                     "--plugin",str((args.build/plugin).resolve()),"--workers","4"]
                            if script=="export_representatives.py":
                                command += ["--per-group","3"]
                            run_stage(command,root/(script+".log"))
                    row["summary"]=summarize(root,read_json(args.output/f'baseline-{row["baseline_id"]}/spec-run.json'),
                                            read_json(root/"spec-run.json"))
                    write_json(args.output/"campaign.json",state)
        state["status"]="completed"
    except BaseException as error:
        state.update(status="failed",error=repr(error))
        raise
    finally:
        write_json(args.output/"campaign.json",state)


if __name__=="__main__":
    main()
