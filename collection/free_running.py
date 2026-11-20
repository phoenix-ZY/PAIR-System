"""Periodically record PT from a continuously running single-thread process."""
import argparse
import json
import os
from pathlib import Path
import random
import signal
import subprocess
import time

from pmu import PersistentCounters
from resident_capture_v3 import PerfRecord, capture_burst, sha, thread_identity


def write_json(path, value):
    temporary = path.with_suffix(".partial")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    temporary.replace(path)


def process_status(pid):
    fields = {}
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        key, value = line.split(":", 1)
        if key in ("State", "TracerPid", "Threads", "Cpus_allowed_list"):
            fields[key] = value.strip()
    if fields["TracerPid"] != "0" or fields["Threads"] != "1":
        raise ValueError(f"Expected one untraced thread: {fields}")
    if fields["State"].startswith(("T", "t")):
        raise ValueError(f"Unexpected stopped target: {fields}")
    return fields


def pmu_bounds(burst):
    """Bracket asynchronous PT start/end using cumulative PMU reads."""
    records = {key: burst[key]["records"][0] for key in "ABCD"}
    if any(not row["valid"] for row in records.values()):
        raise ValueError("Invalid PMU snapshot")
    if len({(row["tid"], row["starttime_ticks"]) for row in records.values()}) != 1:
        raise ValueError("PMU target identity changed")
    lower = {}
    upper = {}
    for event in records["A"]["raw"]:
        values = [records[key]["raw"][event] for key in "ABCD"]
        if values != sorted(values):
            raise ValueError("Nonmonotone PMU snapshots")
        lower[event] = values[2] - values[1]
        upper[event] = values[3] - values[0]
    enabled = records["D"]["time_enabled_ns"] - records["A"]["time_enabled_ns"]
    running = records["D"]["time_running_ns"] - records["A"]["time_running_ns"]
    return dict(lower=lower, upper=upper, running_fraction=running / max(1, enabled),
                relative_width={k: (upper[k] - lower[k]) / max(1, (upper[k] + lower[k]) / 2)
                                for k in ("instructions", "cycles")})


def collect(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        raise ValueError("Missing target command")
    executable = Path(command[0]).resolve(strict=True)
    os.sched_setaffinity(0, {args.controller_cpu})
    environment = dict(os.environ, OMP_NUM_THREADS="1", OMP_DYNAMIC="FALSE",
                       OPENBLAS_NUM_THREADS="1", MKL_NUM_THREADS="1")
    plan = dict(command=command, cwd=str(args.cwd.resolve()), executable_sha256=sha(executable),
                cpu=args.cpu, recorder_cpu=args.recorder_cpu, controller_cpu=args.controller_cpu,
                interval_s=args.interval, burst_s=args.burst, jitter=args.jitter, seed=args.seed,
                duration_limit_s=args.duration, raw_limit_bytes=args.raw_limit_bytes,
                pebs_enabled=False, debugger=False, pmu_library=str(args.pmu_library.resolve()),
                source_sha256=sha(__file__), pt_enabled=not args.no_pt, bursts=[])
    write_json(output / "run.json", plan)
    target = recorder = None
    started = time.monotonic()
    try:
        with (output / "stdout").open("wb") as stdout, (output / "stderr").open("wb") as stderr, \
             (args.stdin or Path(os.devnull)).open("rb") as stdin:
            target = subprocess.Popen(["taskset", "-c", str(args.cpu), *command],
                                      cwd=args.cwd, env=environment, stdin=stdin,
                                      stdout=stdout, stderr=stderr, start_new_session=True)
        plan.update(pid=target.pid, launched_ns=time.monotonic_ns())
        while target.poll() is None and Path(f"/proc/{target.pid}/exe").resolve() != executable:
            if time.monotonic() - started > 5:
                raise TimeoutError("Target did not exec the expected binary")
            time.sleep(.001)
        plan["initial_status"] = process_status(target.pid)
        plan["identity"] = thread_identity(target.pid)
        with PersistentCounters([target.pid], args.pmu_library) as counters:
            if not args.no_pt:
                argv = ["perf", "record", "--no-inherit", "-e", "intel_pt/cyc=1/u",
                        "--per-thread", "-T", "--sample-cpu", "--switch-events", "-m", "256,32768",
                        "-t", str(target.pid), "-o", str(output / "trace.data"),
                        "--switch-output=signal", "--no-no-buildid", "--no-no-buildid-cache"]
                recorder = PerfRecord(argv, output / "record", cpu=args.recorder_cpu)
                plan["perf_argv"] = recorder.argv
            plan["ready_age_s"] = time.monotonic() - started
            rng = random.Random(args.seed)
            scheduled = time.monotonic()
            total_bytes = 0
            while target.poll() is None:
                if time.monotonic() - started >= args.duration:
                    plan["end_reason"] = "duration_limit"
                    break
                if total_bytes >= args.raw_limit_bytes:
                    plan["end_reason"] = "raw_byte_limit"
                    break
                deadline = started + args.duration
                time.sleep(max(0, min(scheduled, deadline) - time.monotonic()))
                if time.monotonic() >= deadline:
                    plan["end_reason"] = "duration_limit"
                    break
                if target.poll() is not None:
                    break
                index = len(plan["bursts"])
                folder = output / f"burst-{index:04d}"
                folder.mkdir()
                before = process_status(target.pid)
                (folder / "maps.txt").write_text(Path(f"/proc/{target.pid}/maps").read_text())
                age = time.monotonic() - started
                try:
                    if recorder:
                        burst = capture_burst(recorder, counters, lambda: counters.snapshot().as_dict(),
                                              folder, index, args.burst)
                        raw = Path(burst["file"])
                        raw.rename(folder / "trace.data")
                        burst["file"] = str(folder / "trace.data")
                        burst["bounds"] = pmu_bounds(burst)
                        total_bytes += burst["bytes"]
                    else:
                        burst = dict(snapshot=counters.snapshot().as_dict())
                    burst.update(index=index, age_s=age, status_before=before,
                                 status_after=process_status(target.pid))
                    write_json(folder / "burst.json", burst)
                    plan["bursts"].append(dict(index=index, age_s=age, directory=folder.name, status="recorded"))
                except Exception as error:
                    write_json(folder / "failure.json", dict(error=repr(error), target_exit=target.poll()))
                    plan["bursts"].append(dict(index=index, age_s=age, directory=folder.name, status="failed"))
                    if target.poll() is None:
                        raise
                    break
                write_json(output / "run.json", plan)
                scheduled += args.interval * rng.uniform(1 - args.jitter, 1 + args.jitter)
                scheduled = max(scheduled, time.monotonic())
            plan.setdefault("end_reason", "target_exit")
            plan["raw_bytes"] = total_bytes
    except Exception as error:
        plan["error"] = repr(error)
        raise
    finally:
        if recorder:
            plan["perf_returncode"] = recorder.close()
        if target:
            plan["target_running_at_end"] = target.poll() is None
            if target.poll() is None:
                os.killpg(target.pid, signal.SIGTERM)
                try:
                    target.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(target.pid, signal.SIGKILL)
                    target.wait()
            plan["target_returncode"] = target.returncode
        plan["wall_seconds"] = time.monotonic() - started
        write_json(output / "run.json", plan)
    return plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cwd", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--pmu-library", type=Path, required=True)
    parser.add_argument("--stdin", type=Path)
    parser.add_argument("--duration", type=float, default=60)
    parser.add_argument("--interval", type=float, default=2)
    parser.add_argument("--burst", type=float, default=.010)
    parser.add_argument("--jitter", type=float, default=.20)
    parser.add_argument("--seed", type=int, default=20261120)
    parser.add_argument("--cpu", type=int, default=8)
    parser.add_argument("--controller-cpu", type=int, default=10)
    parser.add_argument("--recorder-cpu", type=int, default=12)
    parser.add_argument("--raw-limit-bytes", type=int, default=4 * 1024**3)
    parser.add_argument("--no-pt", action="store_true")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not (0 < args.burst < args.interval and args.duration > 0 and 0 <= args.jitter < 1):
        parser.error("Require 0 < burst < interval, duration > 0 and 0 <= jitter < 1")
    collect(args)


if __name__ == "__main__":
    main()

