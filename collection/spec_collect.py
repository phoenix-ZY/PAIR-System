"""Run one catalogued SPEC input to completion and validate its official outputs."""
import argparse
import resource
from contextlib import nullcontext
import fcntl
import json
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time

from free_running import write_json
from resident_capture_v3 import sha


def command_rows(path):
    rows = []
    for line in path.read_text().splitlines():
        if not line.strip() or line.startswith(("-E", "-C", "-N", "#")):
            continue
        tokens = shlex.split(line)
        streams = {}
        while tokens and tokens[0].startswith("-"):
            flag = tokens.pop(0)
            if flag == "-k":
                continue
            if flag not in ("-o", "-e", "-i") or not tokens:
                raise ValueError(f"Unsupported SPEC command option {flag}")
            streams[flag] = tokens.pop(0)
        if not tokens:
            raise ValueError("Empty SPEC command")
        rows.append((tokens, streams))
    return rows


def validate(catalog, work, environment):
    setup = Path(catalog["provenance"]["setup_commands"]).parent
    commands = setup / "compare.cmd"
    result = []
    for index, (argv, streams) in enumerate(command_rows(commands)):
        command = argv[:]
        if not Path(command[0]).is_absolute():
            command[0] = str((setup / command[0]).resolve(strict=True))
        stdout = work / streams.get("-o", f"compare-{index}.stdout")
        stderr = work / streams.get("-e", f"compare-{index}.stderr")
        with stdout.open("wb") as out, stderr.open("wb") as err:
            proc = subprocess.run(command, cwd=work, env=environment, stdout=out, stderr=err, timeout=120)
        result.append(dict(argv=command, returncode=proc.returncode, stdout=str(stdout),
                           stderr=str(stderr), stdout_sha256=sha(stdout)))
    return dict(passed=bool(result) and all(r["returncode"] == 0 for r in result),
                commands=result, source=str(commands), source_sha256=sha(commands))


def runtime_environment(catalog):
    environment = dict(os.environ, LC_ALL="C", OMP_NUM_THREADS="1", OMP_DYNAMIC="FALSE",
                       OMP_THREAD_LIMIT="1", OMP_STACKSIZE="120M", OPENBLAS_NUM_THREADS="1",
                       MKL_NUM_THREADS="1")
    suite = Path(catalog["provenance"]["config"]).parents[1]
    environment.update(SPEC=str(suite), SPECPERLLIB=str(suite/"bin/lib")+":"+str(suite/"bin"))
    return environment


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--measurement-lock", type=Path, required=True)
    parser.add_argument("--case", type=int, default=0)
    parser.add_argument("--mode", choices=["baseline", "adaptive", "fixed"], default="adaptive")
    parser.add_argument("--build", type=Path)
    parser.add_argument("--pmu-library", type=Path)
    parser.add_argument("--expected-seconds", type=float)
    parser.add_argument("--max-seconds", type=float, default=7200)
    parser.add_argument("--cpu", type=int, default=8)
    parser.add_argument("--burst", type=float, default=.0005)
    parser.add_argument("--interval", type=float, default=.25)
    parser.add_argument("--initial-delay", type=float, default=0.)
    parser.add_argument("--warmup-limit", type=float, default=2.)
    parser.add_argument("--warmup-fraction", type=float, default=.05)
    args = parser.parse_args()
    if args.case < 0 or args.max_seconds <= 0:
        parser.error("Require nonnegative case index and positive time limit")
    if args.output.exists():
        parser.error("Output already exists; retain it and use a fresh run directory")
    try:
        result = run(args)
    except Exception as error:
        record = args.output.resolve() / "spec-run.json"
        failed = json.loads(record.read_text()) if record.exists() else {}
        failed.update(status="failed", error=repr(error))
        if record.parent.exists():
            write_json(record,failed)
        raise
    if result["status"] != "completed":
        raise SystemExit(1)


def run(args, *, prepared_work=None, defer_validation=False, lock_held=False):
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    catalog = json.loads(args.catalog.read_text())
    if len(catalog["cases"]) != 1 and prepared_work is None:
        raise ValueError("This adapter currently requires a single-invocation catalog; multi-input validation needs an explicit adapter")
    if not 0 <= args.case < len(catalog["cases"]):
        raise ValueError("Case index outside catalog")
    case = catalog["cases"][args.case]
    if case.get("prerequisite") and prepared_work is None:
        raise ValueError("Input requires its recorded prerequisite invocation")
    setup = Path(catalog["provenance"]["setup_commands"]).parent
    invocations = command_rows(setup / "speccmds.cmd")
    streams = invocations[args.case][1]
    environment = runtime_environment(catalog)
    result = dict(program=catalog["name"], family=catalog["family"], case=case, case_index=args.case,
                  mode=args.mode, catalog_sha256=sha(args.catalog), source_sha256=sha(__file__),
                  max_seconds=args.max_seconds, cpu=args.cpu, runner_pid=os.getpid(), status="preparing")
    result["stack_limits_bytes"] = list(resource.getrlimit(resource.RLIMIT_STACK))
    write_json(root / "spec-run.json", result)
    shutil.copy2(args.catalog, root / "catalog.json")
    with (nullcontext() if lock_held else args.measurement_lock.open("a")) as lock:
        if lock is not None:
            fcntl.flock(lock, fcntl.LOCK_EX)
        work = Path(prepared_work).resolve(strict=True) if prepared_work is not None else root / "work"
        source = Path(case["inputs"])
        if prepared_work is None:
            shutil.copytree(source, work)
            actual = {str(p.relative_to(work)):sha(p) for p in work.rglob("*") if p.is_file()}
            if actual != catalog["input_sha256"][str(source)]:
                raise ValueError("Input hash mismatch")
        else:
            if not defer_validation:
                raise ValueError("Shared sequential work requires group validation")
            # The sequence runner verifies this manifest before the first command.
            # Later commands intentionally see outputs made by their predecessors.
            actual = catalog["input_sha256"][str(source)]
            result["shared_work"] = str(work)
        if sha(case["binary"]) != case["binary_sha256"]:
            raise ValueError("Input or binary hash mismatch")
        result["input_sha256"] = actual
        result["status"] = "running"
        write_json(root / "spec-run.json", result)
        started = time.monotonic()
        if args.mode == "baseline":
            stdout = work / streams.get("-o", "stdout")
            stderr = work / streams.get("-e", "stderr")
            with stdout.open("wb") as out, stderr.open("wb") as err, \
                 (work / case["stdin"] if case.get("stdin") else Path(os.devnull)).open("rb") as inp:
                child = subprocess.Popen(["taskset", "-c", str(args.cpu), case["binary"], *case["args"]],
                                         cwd=work, env=environment, stdin=inp, stdout=out, stderr=err,
                                         start_new_session=True)
                timed_out=threading.Event()
                def expire():
                    if child.poll() is None:
                        timed_out.set()
                        try:os.killpg(child.pid,signal.SIGTERM)
                        except ProcessLookupError:pass
                        try:child.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            try:os.killpg(child.pid,signal.SIGKILL)
                            except ProcessLookupError:pass
                timer=threading.Timer(args.max_seconds,expire)
                timer.daemon=True
                timer.start()
                try:
                    child.wait()
                    result["end_reason"] = "time_limit" if timed_out.is_set() else "target_exit"
                finally:
                    timer.cancel()
                    if child.poll() is None:
                        os.killpg(child.pid,signal.SIGTERM)
                        try:child.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            os.killpg(child.pid,signal.SIGKILL)
                            child.wait()
            result.update(runtime_s=time.monotonic()-started, target_returncode=child.returncode)
            result["runtime_measurement"]="event-driven waitpid; timer used only for deadline"
        else:
            if not args.build or not args.pmu_library:
                raise ValueError("Sampling requires --build and --pmu-library")
            command = [sys.executable, str(Path(__file__).with_name("adaptive_collect.py")),
                       "--output", str(root/"capture"), "--cwd", str(work),
                       "--build", str(args.build.resolve()), "--pmu-library", str(args.pmu_library.resolve()),
                       "--max-seconds", str(args.max_seconds), "--cpu", str(args.cpu),
                       "--burst", str(args.burst), "--interval", str(args.interval),
                       "--initial-delay", str(args.initial_delay),
                       "--raw-limit-bytes", str(getattr(args,"raw_limit_bytes",4*1024**3)),
                       "--min-free-bytes", str(getattr(args,"min_free_bytes",0)),
                       "--warmup-limit", str(args.warmup_limit), "--warmup-fraction", str(args.warmup_fraction)]
            if args.mode == "fixed":
                command.append("--fixed")
            if args.expected_seconds:
                command += ["--expected-seconds",str(args.expected_seconds)]
            if case.get("stdin"):
                command += ["--stdin",str(work/case["stdin"])]
            command += ["--",case["binary"],*case["args"]]
            with (root/"collector.stdout").open("wb") as out, (root/"collector.stderr").open("wb") as err:
                finished = subprocess.run(command,env=environment,stdout=out,stderr=err)
            result["collector_returncode"] = finished.returncode
            capture = json.loads((root/"capture/run.json").read_text())
            result.update(runtime_s=capture["runtime_s"], target_returncode=capture["target_returncode"],
                          end_reason=capture["end_reason"])
            for filename, flag in [("stdout","-o"),("stderr","-e")]:
                shutil.copy2(root/"capture"/filename, work/streams.get(flag, filename))
        result["status"] = "completed" if (result["target_returncode"] == 0 and result["end_reason"] == "target_exit"
                                              and result.get("collector_returncode",0) == 0) else "incomplete"
        if result["status"] == "completed":
            if defer_validation:
                result["status"] = "executed_unvalidated"
            else:
                result["validation"] = validate(catalog,work,environment)
                if not result["validation"]["passed"]:
                    result["status"] = "validation_failed"
        write_json(root/"spec-run.json",result)
    print(json.dumps({k:result.get(k) for k in ["program","mode","status","runtime_s","validation"]}),flush=True)
    return result


if __name__ == "__main__":
    main()
