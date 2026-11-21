"""Serial, resumable whole-suite SPEC collection with per-input analysis and failure records."""
import argparse
from collections import Counter
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

from discover_phases import read_json
from free_running import write_json
from resident_capture_v3 import sha
from spec_campaign import run_stage, summarize
from spec_sequence import catalog_layout


def make_inventory(plan):
    seen=set()
    inventory=[]
    for entry in plan:
        name=entry["id"]
        if Path(name).name!=name or name in (".","..") or name in seen:
            raise ValueError("Duplicate or invalid program ID")
        seen.add(name)
        path=Path(entry["catalog"]).resolve(strict=True)
        catalog=read_json(path)
        if catalog["name"]!=name:
            raise ValueError("Plan ID must match the catalog program")
        inventory.append(dict(id=name,catalog=str(path),catalog_sha256=sha(path),
                              family=catalog["family"],size=catalog["cases"][0]["size"],
                              layout=catalog_layout(catalog),status="pending"))
    if not inventory:
        raise ValueError("Empty suite plan")
    return inventory


def verify_analysis(capture, source, build):
    for script,plugin,relative in [("discover_phases.py","stream_windows.so","analysis/summary.json"),
                                   ("export_representatives.py","export_ranges.so","selected/manifest.json")]:
        saved=capture/relative
        if saved.exists():
            data=read_json(saved)
            if (data.get("source_run_sha256",data.get("run_sha256"))!=sha(capture/"run.json")
                    or data["source_sha256"]!=sha(source/script)
                    or data["plugin_sha256"]!=sha(build/plugin)):
                raise ValueError(f"Analysis provenance changed: {saved}")
            for filename,digest in data.get("files",{}).items():
                if sha(saved.parent/filename)!=digest:
                    raise ValueError(f"Export hash changed: {filename}")
        elif saved.parent.exists():
            raise ValueError(f"Partial analysis retained at {saved.parent}; diagnose before retry")
        else:
            command=[sys.executable,str(source/script),"--run",str(capture),
                     "--plugin",str(build/plugin),"--workers","4"]
            if script=="export_representatives.py":
                command += ["--per-group","3"]
            run_stage(command,capture.parent/(script+".log"))


def completed_sequence(path, catalog_hash):
    if not path.exists():
        return None
    result=read_json(path)
    if (result["status"]!="completed" or result["catalog_sha256"]!=catalog_hash
            or not result.get("validation",{}).get("passed")):
        raise ValueError(f"Incomplete sequence retained at {path}; use a fresh attempt")
    for row in result["invocations"]:
        item=read_json(path.parent/row["directory"]/"spec-run.json")
        if item["status"]!="completed" or item["validation"]["evidence_sha256"]!=sha(path.parent/"validation.json"):
            raise ValueError("Sequence validation evidence changed")
    return result


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--plan",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--build",type=Path,required=True)
    p.add_argument("--pmu-library",type=Path,required=True)
    p.add_argument("--measurement-lock",type=Path,required=True)
    p.add_argument("--max-seconds",type=float,default=86400)
    p.add_argument("--raw-limit-bytes",type=int,default=2*1024**3)
    p.add_argument("--min-free-bytes",type=int,default=100*1024**3)
    p.add_argument("--stage",choices=["all","capture","analyze"],default="all")
    p.add_argument("--preflight-only",action="store_true")
    args=p.parse_args()
    if args.max_seconds<=0 or args.raw_limit_bytes<=0 or args.min_free_bytes<0:
        p.error("Invalid runtime or storage budget")
    for name in ["plan","output","build","pmu_library","measurement_lock"]:
        setattr(args,name,getattr(args,name).resolve())
    args.output.mkdir(parents=True,exist_ok=True)
    source=Path(__file__).resolve().parent
    inventory=make_inventory(read_json(args.plan))
    native={name:sha(args.build/name) for name in ["exec_gate","phase_preview.so","stream_windows.so","export_ranges.so"]}
    native["pmu_library"]=sha(args.pmu_library)
    contract=dict(plan_sha256=sha(args.plan),catalogs={r["id"]:r["catalog_sha256"] for r in inventory},
                  official_commands={r["id"]:r["layout"] for r in inventory},
                  sources={s.name:sha(s) for s in source.glob("*.py")},native=native,
                  max_seconds_per_invocation=args.max_seconds,raw_limit_bytes_per_invocation=args.raw_limit_bytes,
                  min_free_bytes=args.min_free_bytes)
    report=args.output/"suite.json"
    # Avoid two controllers writing the same progress file. Measurement exclusion
    # is a separate shared lock also used by earlier collection tools.
    with (args.output/"controller.lock").open("a") as controller:
        fcntl.flock(controller,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if report.exists():
            state=read_json(report)
            if state["contract"]!=contract:
                raise ValueError("Resume contract changed; retain this run and choose a fresh output")
        else:
            count=sum(r["layout"]["invocations"] for r in inventory)
            copied_inputs=2*sum(r["layout"]["input_bytes"] for r in inventory)
            state=dict(contract=contract,entries=inventory,status="prepared",invocations=count,
                       programs=len(inventory),created_unix_s=time.time(),
                       storage_estimate=dict(input_copies_bytes=copied_inputs,
                           raw_budget_bytes=count*args.raw_limit_bytes,
                           estimate_with_index_and_analysis_bytes=copied_inputs+3*count*args.raw_limit_bytes,
                           initial_free_bytes=shutil.disk_usage(args.output).free,
                           note="planning estimate, not a bound on workload output or decoded artifacts"))
        def save():
            state.update(updated_unix_s=time.time(),runner_pid=os.getpid(),stage=args.stage,
                         counts=dict(Counter(r["status"] for r in state["entries"])))
            write_json(report,state)
        save()
        if args.preflight_only:
            print(json.dumps({k:state[k] for k in ["programs","invocations","storage_estimate","counts"]}),flush=True)
            return
        state["status"]="running"
        save()
        try:
            for row in state["entries"]:
                if row["status"] in ("completed","failed","analysis_failed","needs_sampling_followup"):
                    continue
                if args.stage=="capture" and row["status"]=="captured":
                    continue
                required=args.min_free_bytes+row["layout"]["input_bytes"]+3*args.raw_limit_bytes
                if shutil.disk_usage(args.output).free < required:
                    state.update(status="stopped_for_space",required_free_bytes=required)
                    break
                name=row["id"]
                root=args.output/"programs"/name
                root.mkdir(parents=True,exist_ok=True)
                state["active_program"]=name
                try:
                    sequences={}
                    for mode in ["baseline","adaptive"]:
                        row.update(status="running",stage=mode)
                        save()
                        sequence=root/mode/"sequence.json"
                        result=completed_sequence(sequence,row["catalog_sha256"])
                        if result is None:
                            if args.stage=="analyze":
                                raise ValueError("Analysis requested before complete capture")
                            command=[sys.executable,str(source/"spec_sequence.py"),"--catalog",row["catalog"],
                                     "--output",str(sequence.parent),"--mode",mode,"--build",str(args.build),
                                     "--pmu-library",str(args.pmu_library),"--measurement-lock",str(args.measurement_lock),
                                     "--max-seconds",str(args.max_seconds),"--raw-limit-bytes",str(args.raw_limit_bytes),
                                     "--min-free-bytes",str(args.min_free_bytes)]
                            if mode=="adaptive":
                                command += ["--baseline",str(root/"baseline/sequence.json")]
                            run_stage(command,root/(mode+".log"))
                            result=completed_sequence(sequence,row["catalog_sha256"])
                        sequences[mode]=result
                    row.update(status="captured",stage="capture_complete")
                    row["runtime_s"]={mode:result["runtime_s"] for mode,result in sequences.items()}
                    save()
                    if args.stage=="capture":
                        continue
                    row.update(status="analyzing",stage="decode_export")
                    save()
                    row.setdefault("inputs",[])
                    with args.measurement_lock.open("a") as lock:
                        fcntl.flock(lock,fcntl.LOCK_EX)
                        for index,invocation in enumerate(sequences["adaptive"]["invocations"]):
                            adaptive=root/"adaptive"/invocation["directory"]
                            baseline=root/"baseline"/sequences["baseline"]["invocations"][index]["directory"]
                            row["active_case"]=index
                            save()
                            try:
                                verify_analysis(adaptive/"capture",source,args.build)
                                summary=summarize(adaptive,read_json(baseline/"spec-run.json"),read_json(adaptive/"spec-run.json"))
                                item=dict(index=index,status="completed",summary=summary)
                            except Exception as error:
                                item=dict(index=index,status="failed",error=repr(error))
                            row["inputs"]=[r for r in row["inputs"] if r["index"]!=index]+[item]
                            save()
                    row["status"]="completed" if all(r["status"]=="completed" for r in row["inputs"]) else "analysis_failed"
                    if row["status"]=="completed" and any(r["summary"].get("sampling_stopped_reason")
                            or not r["summary"]["selected_eligible_windows"] for r in row["inputs"]):
                        row["status"]="needs_sampling_followup"
                    row["stage"]="finished"
                except Exception as error:
                    row.update(status="failed",error=repr(error))
                save()
            else:
                state["status"]="completed_with_followups" if any(r["status"] in ("failed","analysis_failed","needs_sampling_followup") for r in state["entries"]) else "completed"
            state.pop("active_program",None)
        except BaseException as error:
            state.update(status="interrupted",error=repr(error))
            raise
        finally:
            save()


if __name__=="__main__":
    main()
