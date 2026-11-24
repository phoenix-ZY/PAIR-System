"""Collect complete executions with asynchronous PT previews and adaptive sampling."""
import argparse
from concurrent.futures import ProcessPoolExecutor
import json
import multiprocessing
import os
from pathlib import Path
import random
import resource
import shutil
import signal
import subprocess
import threading
import time

from free_running import pmu_bounds, process_status, write_json
from phase_feedback import SamplingPolicy, preview_burst, budget_interval
from resident_capture_v3 import PerfExited, PerfRecord, capture_burst, sha, thread_identity


def normal_exit_tail(error, child, recorder, exit_event, timeout=2.):
    """Accept only a recorder exit followed by confirmed normal target termination.

    A completed workload may reach perf before the waitpid observer is scheduled.
    A bounded wait avoids treating that scheduling delay as a failed invocation.
    The incomplete gate is never accepted as a measurement.
    """
    if not isinstance(error, PerfExited) or error.returncode != 0:
        return False
    if child.poll() is None:
        exit_event.wait(timeout)
    return child.poll() == 0 and recorder.p.poll() == 0


def collect(args):
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=False)
    command = args.command[1:] if args.command and args.command[0] == "--" else args.command
    if not command:
        raise ValueError("Missing workload command")
    os.sched_setaffinity(0, {10})
    plan = dict(command=command, cwd=str(args.cwd.resolve()), executable_sha256=sha(command[0]),
                source_sha256=sha(__file__), policy_sha256=sha(Path(__file__).with_name("phase_feedback.py")),
                protocol="adaptive-code-preview-v1",
                cpu=args.cpu, controller_cpu=10, recorder_cpu=12, worker_cpus=[32,34],
                max_seconds=args.max_seconds, expected_seconds=args.expected_seconds,
                initial_interval_s=args.interval, initial_burst_s=args.burst, fixed=args.fixed,
                seed=args.seed, jitter=.2, calibration_s=[.00025,.0005,.001,.0025]*2,
                warmup_limit_s=args.warmup_limit, warmup_fraction=args.warmup_fraction,
                pmu_width_limit=.25, max_pending=4,
                preview_tv_threshold=.15, preview_instruction_period=1024,
                stack_limits_bytes=list(resource.getrlimit(resource.RLIMIT_STACK)),
                raw_limit_bytes=args.raw_limit_bytes, min_free_bytes=args.min_free_bytes,
                bursts=[], decisions=[], debugger=False, pebs_enabled=False)
    snapshot = root / "source"
    snapshot.mkdir()
    source = Path(__file__).resolve().parent
    for path in sorted(source.glob("*.py")):
        shutil.copy2(path, snapshot / path.name)
    for path in sorted(source.glob("*.c")):
        shutil.copy2(path, snapshot / path.name)
    plan["source_files"] = {p.name:sha(p) for p in snapshot.iterdir()}
    plan["native_files"] = {name:sha(args.build/name) for name in ["exec_gate","phase_preview.so","stream_windows.so","export_ranges.so"]}
    plan["pmu_library_sha256"] = sha(args.pmu_library)
    plan["environment"] = dict(python=os.sys.version, kernel=os.uname().release,
                                perf=subprocess.check_output(["perf","--version"],text=True).strip())
    write_json(root/"run.json",plan)
    launcher = (args.build/"exec_gate").resolve()
    descriptor, release = os.pipe()
    child = recorder = pool = None
    exit_event = threading.Event()
    exit_info = {}
    pending = []
    policy = SamplingPolicy(args.interval,args.burst,args.expected_seconds)
    plan["maximum_nominal_interval_s"] = policy.maximum_interval
    plan["short_run_mode"] = bool(args.expected_seconds and args.expected_seconds < 2.)
    if plan["short_run_mode"] and not args.fixed:
        plan["calibration_s"]=[]
        policy.burst=.0025
        policy.interval=.05
    plan["initial_delay_s"]=args.initial_delay
    rng = random.Random(args.seed)
    released_ns = None
    try:
        with (root/"stdout").open("wb") as stdout, (root/"stderr").open("wb") as stderr, \
             (args.stdin or Path(os.devnull)).open("rb") as stdin:
            child = subprocess.Popen(["taskset","-c",str(args.cpu),str(launcher),str(descriptor),*command],
                                     cwd=args.cwd,stdin=stdin,stdout=stdout,stderr=stderr,
                                     pass_fds=(descriptor,),start_new_session=True)
        os.close(descriptor)
        descriptor = None
        deadline = time.monotonic()+5
        while child.poll() is None and Path(f"/proc/{child.pid}/exe").resolve() != launcher:
            if time.monotonic()>deadline:
                raise TimeoutError("Launch helper did not become ready")
            time.sleep(.001)
        plan.update(pid=child.pid, initial_status=process_status(child.pid), identity=thread_identity(child.pid))
        from pmu import PersistentCounters
        with PersistentCounters([child.pid],args.pmu_library) as counters:
            argv=["perf","record","--no-inherit","-e","intel_pt/cyc=1/u",
                  "--per-thread","-T","--sample-cpu","--switch-events","-m","256,32768",
                  "-t",str(child.pid),"-o",str(root/"trace.data"),
                  "--switch-output=signal","--no-no-buildid","--no-no-buildid-cache"]
            recorder=PerfRecord(argv,root/"record",cpu=12)
            plan["perf_argv"]=recorder.argv
            pool=ProcessPoolExecutor(max_workers=2,mp_context=multiprocessing.get_context("spawn"),
                                     initializer=os.sched_setaffinity,initargs=(0,{32,34}))
            warm_workers=[pool.submit(time.sleep,.1) for _ in range(2)]
            for future in warm_workers:
                future.result()
            def observe_exit():
                child.wait()
                exit_info["clock_ns"]=time.monotonic_ns()
                exit_event.set()
            threading.Thread(target=observe_exit,daemon=True).start()
            released_ns=time.monotonic_ns()
            plan["launch_clock_ns"]=released_ns
            os.write(release,b"G")
            os.close(release)
            release=None
            while child.poll() is None and Path(f"/proc/{child.pid}/exe").resolve() != Path(command[0]).resolve():
                time.sleep(.0001)
            plan["first_ready_age_s"]=(time.monotonic_ns()-released_ns)/1e9
            next_sample=time.monotonic()+args.initial_delay
            total_bytes=0
            recent_bytes=[]
            budget_floor=0.
            with (root/"events.jsonl").open("w") as events:
                while not exit_event.is_set():
                    now=time.monotonic()
                    age=(time.monotonic_ns()-released_ns)/1e9
                    if age>=args.max_seconds:
                        plan["end_reason"]="time_limit"
                        break
                    remaining=[]
                    for future, folder in pending:
                        if not future.done():
                            remaining.append((future,folder))
                            continue
                        feedback=future.result()
                        change=policy.observe(feedback)
                        if args.fixed:
                            policy.interval=args.interval
                            policy.burst=args.burst
                        change.update(source=folder.name, applied_age_s=age,
                                      preview_latency_s=feedback["processing_s"],
                                      feedback_age_s=feedback.get("age_s"),
                                      pending=len(pending)-1, fixed=args.fixed)
                        plan["decisions"].append(change)
                        events.write(json.dumps(change)+"\n")
                        events.flush()
                        if change["reason"] in ("new_code_distribution", "recurring_phase_transition") and not args.fixed:
                            next_sample=min(next_sample,now+max(policy.interval,budget_floor))
                    pending=remaining
                    if total_bytes>=args.raw_limit_bytes:
                        plan["sampling_stopped_reason"]="raw_byte_limit"
                    if args.min_free_bytes and shutil.disk_usage(root).free < args.min_free_bytes:
                        plan["sampling_stopped_reason"]="free_space_reserve"
                    if plan.get("sampling_stopped_reason"):
                        exit_event.wait(.05)
                        continue
                    if now<next_sample or len(pending)>=plan["max_pending"]:
                        exit_event.wait(.02)
                        continue
                    index=len(plan["bursts"])
                    folder=root/f"burst-{index:04d}"
                    folder.mkdir()
                    status=process_status(child.pid)
                    (folder/"maps.txt").write_text(Path(f"/proc/{child.pid}/maps").read_text())
                    duration=plan["calibration_s"][index] if index<len(plan["calibration_s"]) and not args.fixed else policy.burst
                    try:
                        burst=capture_burst(recorder,counters,lambda:counters.snapshot().as_dict(),folder,index,duration)
                        Path(burst["file"]).rename(folder/"trace.data")
                        burst["file"]=str(folder/"trace.data")
                        burst.update(bounds=pmu_bounds(burst),age_s=age,index=index,status_before=status)
                        try:
                            burst["status_after"]=process_status(child.pid)
                            after_maps=Path(f"/proc/{child.pid}/maps").read_text()
                            if after_maps.strip():
                                (folder/"maps.txt").write_text(after_maps)
                            else:
                                burst["maps_after_unavailable"]=True
                        except (FileNotFoundError,ProcessLookupError):
                            if child.poll() is None:
                                raise
                            # The A/B/C/D gate already finished. Exit during file rotation
                            # does not invalidate it; retain the pre-gate maps for auditing.
                            burst["status_after"]=dict(State="exited after gate",returncode=child.returncode)
                        write_json(folder/"burst.json",burst)
                        total_bytes+=burst["bytes"]
                        recent_bytes=(recent_bytes+[burst["bytes"]])[-8:]
                        row=dict(index=index,age_s=age,directory=folder.name,status="recorded",
                                 requested_s=duration,scheduled_interval_s=policy.interval,
                                 budget_min_interval_s=budget_floor,pending=len(pending))
                        plan["bursts"].append(row)
                        future=pool.submit(preview_burst,folder,(args.build/"phase_preview.so").resolve(),
                                           plan["worker_cpus"][index%2],command[0])
                        pending.append((future,folder))
                    except Exception as error:
                        failure=dict(error=repr(error),exit_code=child.poll())
                        write_json(folder/"failure.json",failure)
                        row=dict(index=index,age_s=age,directory=folder.name,status="failed")
                        plan["bursts"].append(row)
                        if normal_exit_tail(error,child,recorder,exit_event):
                            row["status"]="discarded_exit_tail"
                            failure.update(disposition="discarded_exit_tail",target_returncode=child.returncode,
                                           perf_returncode=recorder.p.returncode)
                            write_json(folder/"failure.json",failure)
                            plan["exit_tail"]=dict(directory=folder.name,**failure)
                            plan["end_reason"]="target_exit"
                            break
                        raise
                    plan["raw_bytes"]=total_bytes
                    plan["preview_pending"]=len(pending)
                    write_json(root/"run.json",plan)
                    budget_floor=budget_interval(sum(recent_bytes)/len(recent_bytes),total_bytes,
                                                 args.raw_limit_bytes,args.expected_seconds,age)
                    next_sample=time.monotonic()+max(policy.interval*rng.uniform(.8,1.2),budget_floor)
            plan.setdefault("end_reason","target_exit")
    except (FileNotFoundError, ProcessLookupError) as error:
        if child and child.poll() == 0 and released_ns:
            plan["end_reason"]="target_exit"
            plan["exit_race"]=repr(error)
        else:
            plan["error"]=repr(error)
            raise
    except Exception as error:
        plan["error"]=repr(error)
        raise
    finally:
        if release is not None:
            os.close(release)
        if descriptor is not None:
            os.close(descriptor)
        if child:
            if child.poll() is None:
                os.killpg(child.pid,signal.SIGTERM)
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(child.pid,signal.SIGKILL)
                    child.wait()
            plan["target_returncode"]=child.returncode
            ended=exit_info.get("clock_ns",time.monotonic_ns())
            plan["exit_clock_ns"]=ended
            plan["runtime_s"]=(ended-released_ns)/1e9 if released_ns else 0
            plan["warmup_seconds"]=min(args.warmup_limit,args.warmup_fraction*plan["runtime_s"])
        if recorder:
            plan["perf_returncode"]=recorder.close()
        if pool:
            pool.shutdown(wait=True,cancel_futures=False)
            for future,folder in pending:
                try:
                    future.result()
                except Exception as error:
                    plan.setdefault("preview_errors",[]).append(dict(directory=folder.name,error=repr(error)))
        plan["preview_pending"]=0
        plan.setdefault("end_reason","collector_error" if "error" in plan else "target_exit")
        write_json(root/"run.json",plan)
    return plan


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--cwd",type=Path,required=True)
    p.add_argument("--build",type=Path,required=True)
    p.add_argument("--pmu-library",type=Path,required=True)
    p.add_argument("--stdin",type=Path)
    p.add_argument("--max-seconds",type=float,default=7200)
    p.add_argument("--expected-seconds",type=float)
    p.add_argument("--cpu",type=int,default=8)
    p.add_argument("--burst",type=float,default=.0005)
    p.add_argument("--interval",type=float,default=.25)
    p.add_argument("--initial-delay",type=float,default=0.)
    p.add_argument("--seed",type=int,default=20261120)
    p.add_argument("--raw-limit-bytes",type=int,default=4*1024**3)
    p.add_argument("--min-free-bytes",type=int,default=0)
    p.add_argument("--warmup-limit",type=float,default=2.)
    p.add_argument("--warmup-fraction",type=float,default=.05)
    p.add_argument("--fixed",action="store_true")
    p.add_argument("command",nargs=argparse.REMAINDER)
    a=p.parse_args()
    if (a.max_seconds<=0 or not 0<a.burst<a.interval or a.warmup_limit<0
            or not 0<=a.warmup_fraction<=1 or a.raw_limit_bytes<=0 or a.initial_delay<0 or a.min_free_bytes<0):
        p.error("Require positive runtime/budget, 0 < burst < interval, nonnegative startup cutoff and fraction in [0,1]")
    collect(a)


if __name__=="__main__":
    main()
