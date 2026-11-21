"""Run every official invocation in order, retaining dependencies and group validation."""
import argparse
import copy
import fcntl
import json
import os
from pathlib import Path
import shutil
import time

from free_running import write_json
from resident_capture_v3 import sha
from spec_collect import command_rows, run, runtime_environment, validate


def catalog_layout(catalog):
    """Fail before measurement if the registered calls differ from SPEC runsetup."""
    cases = catalog["cases"]
    setup = Path(catalog["provenance"]["setup_commands"])
    rows = command_rows(setup)
    if not cases or len(rows) != len(cases):
        raise ValueError("Catalog and official invocation counts differ")
    if len({c["inputs"] for c in cases}) != 1:
        raise ValueError("Sequential adapter requires one registered input tree")
    for index, (case, (argv, streams)) in enumerate(zip(cases, rows)):
        official = (setup.parent / argv[0]).resolve(strict=True)
        if (sha(official) != case["binary_sha256"] or sha(case["binary"]) != case["binary_sha256"]
                or argv[1:] != case["args"] or streams.get("-i") != case.get("stdin")):
            raise ValueError(f"Invocation {index} differs from official runsetup")
        if case.get("prerequisite"):
            # Current catalogs explicitly describe the x264 pass-1 -> pass-2 edge.
            # Unknown dependency types require an adapter, never silent omission.
            previous = cases[index-1]["args"] if index else []
            args = case["args"]
            if (case["prerequisite"] != "pass-1 statistics" or index == 0
                    or "--pass" not in previous or "--pass" not in args
                    or previous[previous.index("--pass")+1] != "1"
                    or args[args.index("--pass")+1] != "2"
                    or previous[previous.index("--stats")+1] != args[args.index("--stats")+1]):
                raise ValueError(f"Unsupported prerequisite for invocation {index}")
    comparisons = command_rows(setup.parent / "compare.cmd")
    if not comparisons:
        raise ValueError("No official output validation commands")
    source = Path(cases[0]["inputs"])
    files = [p for p in source.rglob("*") if p.is_file()]
    return dict(invocations=len(cases), comparisons=len(comparisons),
                input_bytes=sum(p.stat().st_size for p in files),
                command_sha256=sha(setup), compare_sha256=sha(setup.parent/"compare.cmd"))


def run_sequence(args):
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    catalog = json.loads(args.catalog.read_text())
    state = dict(program=catalog["name"], family=catalog["family"], mode=args.mode,
                 catalog_sha256=sha(args.catalog), source_sha256=sha(__file__),
                 status="preparing", runner_pid=os.getpid(), started_unix_s=time.time(),
                 invocations=[], max_seconds_per_invocation=args.max_seconds,
                 raw_limit_bytes_per_invocation=args.raw_limit_bytes,
                 min_free_bytes=args.min_free_bytes)
    write_json(root/"sequence.json",state)
    shutil.copy2(args.catalog,root/"catalog.json")
    try:
        state["layout"] = catalog_layout(catalog)
        baseline = json.loads(args.baseline.read_text()) if args.baseline else None
        if baseline and (baseline["status"] != "completed" or baseline["mode"] != "baseline"
                         or baseline["catalog_sha256"] != state["catalog_sha256"]
                         or len(baseline["invocations"]) != len(catalog["cases"])
                         or baseline["layout"] != state["layout"]):
            raise ValueError("Baseline is not a validated execution of the same complete catalog")
        if args.mode != "baseline" and baseline is None:
            raise ValueError("Capture requires a completed matching baseline sequence")
        with args.measurement_lock.open("a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            required = args.min_free_bytes + state["layout"]["input_bytes"] + args.raw_limit_bytes
            if shutil.disk_usage(root).free < required:
                raise OSError("Insufficient free space before copying inputs")
            source = Path(catalog["cases"][0]["inputs"])
            work = root/"work"
            shutil.copytree(source,work)
            actual = {str(p.relative_to(work)):sha(p) for p in work.rglob("*") if p.is_file()}
            if actual != catalog["input_sha256"][str(source)]:
                raise ValueError("Registered input tree changed")
            state["input_sha256"] = actual
            state["status"] = "running"
            for index, case in enumerate(catalog["cases"]):
                if shutil.disk_usage(root).free < args.min_free_bytes + args.raw_limit_bytes:
                    raise OSError("Free-space reserve reached between invocations")
                state["active_case"] = index
                if case.get("prerequisite"):
                    stats=work/case["args"][case["args"].index("--stats")+1]
                    if not stats.is_file() or not stats.stat().st_size:
                        raise ValueError("x264 pass-1 statistics missing before pass 2")
                    dependencies={str(p.relative_to(work)):sha(p)
                                  for p in stats.parent.glob(stats.name+"*") if p.is_file()}
                    state.setdefault("generated_dependencies",{})[str(index)]=dependencies
                write_json(root/"sequence.json",state)
                case_args = copy.copy(args)
                case_args.case = index
                case_args.output = root/"invocations"/f"case-{index:02d}"
                case_args.expected_seconds = baseline["invocations"][index]["runtime_s"] if baseline else None
                result = run(case_args,prepared_work=work,defer_validation=True,lock_held=True)
                state["invocations"].append(dict(index=index, instance=case.get("instance"),
                                                 directory=str(case_args.output.relative_to(root)),
                                                 runtime_s=result["runtime_s"], status=result["status"]))
                write_json(root/"sequence.json",state)
                if result["status"] != "executed_unvalidated":
                    raise RuntimeError(f"Invocation {index} did not finish normally")
            state["status"] = "validating"
            write_json(root/"sequence.json",state)
            validation = validate(catalog,work,runtime_environment(catalog))
            write_json(root/"validation.json",validation)
            if not validation["passed"]:
                raise ValueError("Official whole-sequence output validation failed")
            # Every compare.cmd entry ran on the shared tree after every official
            # invocation. x264's overwritten frames are checked with SPEC's own
            # ordering, never a guessed per-command subset of its comparisons.
            state["validation"] = validation
            for row in state["invocations"]:
                path = root/row["directory"]/"spec-run.json"
                result = json.loads(path.read_text())
                result.update(status="completed",validation=dict(passed=True,
                    scope="official complete invocation sequence",sequence=str(root/"sequence.json"),
                    evidence=str(root/"validation.json"),evidence_sha256=sha(root/"validation.json")))
                write_json(path,result)
                row["status"] = "completed"
            state.update(status="completed",runtime_s=sum(r["runtime_s"] for r in state["invocations"]))
    except BaseException as error:
        state.update(status="failed",error=repr(error))
        raise
    finally:
        state["finished_unix_s"] = time.time()
        write_json(root/"sequence.json",state)
    return state


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--catalog",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--measurement-lock",type=Path,required=True)
    p.add_argument("--mode",choices=["baseline","adaptive","fixed"],required=True)
    p.add_argument("--baseline",type=Path)
    p.add_argument("--build",type=Path,required=True)
    p.add_argument("--pmu-library",type=Path,required=True)
    p.add_argument("--max-seconds",type=float,default=86400)
    p.add_argument("--raw-limit-bytes",type=int,default=2*1024**3)
    p.add_argument("--min-free-bytes",type=int,default=100*1024**3)
    p.add_argument("--cpu",type=int,default=8)
    p.add_argument("--burst",type=float,default=.0005)
    p.add_argument("--interval",type=float,default=.25)
    p.add_argument("--initial-delay",type=float,default=0.)
    p.add_argument("--warmup-limit",type=float,default=2.)
    p.add_argument("--warmup-fraction",type=float,default=.05)
    args=p.parse_args()
    if args.max_seconds<=0 or args.raw_limit_bytes<=0 or args.min_free_bytes<0:
        p.error("Invalid runtime or disk budget")
    print(json.dumps(run_sequence(args)),flush=True)


if __name__=="__main__":
    main()
