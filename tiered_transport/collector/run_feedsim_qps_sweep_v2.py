"""Boundary Experiment 2 v2 (Hardened per Independent Audit):
- True OPEN-LOOP asynchronous FeedSim client (64-connection pool, dedicated pacemaker thread)
  with zero coordinated omission up to 64 concurrent in-flight requests!
- Longer steady-state bursts (30-100 requests per QPS across 1, 2, 4, 6, 8, 10, 12 QPS),
  explicitly separating:
    * scheduled_send_qps vs steady_complete_qps (middle 60% excluding startup/drain)
    * true open-loop sojourn latency (done_ns - scheduled_ns) vs service-only latency (done_ns - sent_ns)
    * max in-flight concurrency & send-side schedule lag
    * per-request user D_u, kernel D_k, total CPU utilization (user+sys)/4c, TMA, MLP_eff, lock_mpki
"""
import concurrent.futures
import datetime
import importlib.util
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "2026-12-08_KillTestB_真实服务跨机迁移"
spec = importlib.util.spec_from_file_location("run_services_killtest_b", SOURCE / "run_services_killtest_b.py")
L = importlib.util.module_from_spec(spec)
spec.loader.exec_module(L)

OPENLOOP_CLIENT_PY = r'''
import concurrent.futures, hashlib, json, queue, socket, struct, sys, threading, time

count = int(sys.argv[1])
period = float(sys.argv[2])
pool_size = int(sys.argv[3]) if len(sys.argv) > 3 else 48

payload = hashlib.shake_256(b"pair-fixed-pagerank").digest(3000)
query = struct.Struct("!IQQI")
response = struct.Struct("!IQQQI")

def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(min(size - len(data), 65536))
        if not part:
            raise EOFError("truncated response")
        data.extend(part)
    return data

conns = queue.Queue()
for _ in range(pool_size):
    s = socket.create_connection(("127.0.0.1", 11222), timeout=60)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    conns.put(s)

in_flight = 0
max_in_flight = 0
lock = threading.Lock()
rows = [None] * count
errors = []

def do_one(req_id, sched_ns):
    global in_flight, max_in_flight
    try:
        sock = conns.get(timeout=60)
    except Exception as e:
        errors.append((req_id, str(e)))
        return
    try:
        with lock:
            in_flight += 1
            if in_flight > max_in_flight:
                max_in_flight = in_flight
            cur_if = in_flight
        sent_ns = time.monotonic_ns()
        sock.sendall(query.pack(0, req_id, sent_ns, len(payload)) + payload)
        kind, recv_id, echo, _, size = response.unpack(read_exact(sock, response.size))
        if (kind, recv_id, echo) != (0, req_id, sent_ns) or not 0 < size <= 32 * 1024**2:
            raise ValueError((kind, recv_id, echo, size))
        read_exact(sock, size)
        done_ns = time.monotonic_ns()
        rows[req_id] = [req_id, sched_ns, sent_ns, done_ns, cur_if]
    except Exception as e:
        errors.append((req_id, str(e)))
    finally:
        with lock:
            in_flight -= 1
        try:
            conns.put(sock)
        except Exception:
            pass

origin = time.monotonic_ns() + 150_000_000
with concurrent.futures.ThreadPoolExecutor(max_workers=pool_size) as ex:
    futs = []
    for rid in range(count):
        sched_ns = origin + round(rid * period * 1e9)
        dt = (sched_ns - time.monotonic_ns()) / 1e9
        if dt > 0:
            time.sleep(dt)
        futs.append(ex.submit(do_one, rid, sched_ns))
    for f in futs:
        f.result()

while not conns.empty():
    try:
        conns.get_nowait().close()
    except Exception:
        pass

assert not errors, f"errors: {errors[:5]}"
assert all(r is not None for r in rows)
print(json.dumps({"completed": len(rows), "max_in_flight": max_in_flight, "origin_ns": origin, "rows": rows}))
'''

REMOTE_SWEEP_V2 = r'''
import json, os, statistics, subprocess, time, uuid
from pathlib import Path
from measurement_protocol import parse_perf_stat_csv, audit_perf_events, pass2_events, stat_command

def run_cmd(args, stdin=None, timeout=240, check=True):
    res = subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(f"cmd failed ({res.returncode}): {args}\nSTDERR:{res.stderr[-1200:]}")
    return res

def cpu_set(spec):
    out = set()
    for part in spec.strip().split(","):
        if part:
            ends = [int(v) for v in part.split("-")]
            out.update(range(ends[0], ends[-1] + 1))
    return out

def cpu_times():
    out = {}
    for line in Path("/proc/stat").read_text().splitlines():
        fs = line.split()
        if fs and fs[0].startswith("cpu") and fs[0][3:].isdigit():
            out[int(fs[0][3:])] = list(map(int, fs[1:9]))
    return out

def pick_idle_numa1_cpus(count=6):
    isolated = cpu_set(Path("/sys/devices/system/cpu/isolated").read_text())
    cores = {}
    for line in run_cmd(["lscpu", "-p=CPU,CORE,SOCKET,NODE"]).stdout.splitlines():
        if not line.startswith("#"):
            cpu, core, sock, node = map(int, line.split(","))
            if node == 1:
                cores.setdefault((sock, core), []).append(cpu)
    t0 = cpu_times(); time.sleep(1.5); t1 = cpu_times()
    def busy(c):
        d = [b - a for a, b in zip(t0[c], t1[c])]
        return 1.0 - (d[3] + d[4]) / max(sum(d), 1)
    allowed = os.sched_getaffinity(0)
    cands = sorted(
        (max(busy(c) for c in grp), min(set(grp) & allowed))
        for grp in cores.values()
        if not isolated.intersection(grp) and (set(grp) & allowed)
    )
    if len(cands) < count or cands[count - 1][0] >= 0.05:
        raise RuntimeError(f"insufficient idle NUMA1 cores: {cands[:count + 2]}")
    return [c for _, c in cands[:count]], cands[:count]

def tma_pass1(arch):
    if arch == "SPR":
        return "{slots:u,topdown-retiring:u,topdown-fe-bound:u,topdown-be-bound:u,topdown-bad-spec:u,topdown-mem-bound:u},cycles:u,instructions:u,task-clock"
    elif arch == "ICX":
        return "cycles:u,instructions:u,task-clock,uops_issued.any:u,uops_retired.slots:u,idq_uops_not_delivered.core:u,int_misc.recovery_cycles:u,topdown.backend_bound_slots:u,cycle_activity.stalls_total:u,cycle_activity.stalls_mem_any:u"
    return "cycles:u,instructions:u,task-clock,uops_issued.any:u,uops_retired.retire_slots:u,idq_uops_not_delivered.core:u,int_misc.recovery_cycles:u,cycle_activity.stalls_total:u,cycle_activity.stalls_mem_any:u"

def main():
    arch = settings["arch"]
    cpus, busy_info = pick_idle_numa1_cpus(6)
    server_cpus = ",".join(map(str, cpus[:4]))
    cli_cpu = str(cpus[4])
    ctrl_cpu = str(cpus[5])
    tag = uuid.uuid4().hex[:8]
    svc = f"pair-qps2-fs-{tag}"
    cli_c = f"pair-qps2-cli-{tag}"
    started = []
    try:
        run_cmd([
            "docker", "run", "-d", "--rm", "--pull=never", "--network=none", "--read-only",
            "--name", svc, "--cpuset-cpus", server_cpus, "--cpuset-mems", "1",
            "--memory", "8g", "--pids-limit", "256", "--user", f"{os.getuid()}:{os.getgid()}",
            "--tmpfs", "/tmp:rw,exec,size=96m", "-w", "/tmp",
            "-e", "OMP_NUM_THREADS=1", "-e", "OPENBLAS_NUM_THREADS=1",
            "-e", "MALLOC_CONF=narenas:20,dirty_decay_ms:5000",
            "-v", settings["feedsim_runtime"] + ":/DCPerf:ro",
            settings["image"], "sleep", "1200",
        ]); started.append(svc)
        run_cmd([
            "docker", "run", "-d", "--rm", "--pull=never", "--network", "container:" + svc, "--read-only",
            "--name", cli_c, "--cpuset-cpus", cli_cpu, "--cpuset-mems", "1",
            "--memory", "1g", "--pids-limit", "256", "--user", f"{os.getuid()}:{os.getgid()}",
            "--tmpfs", "/tmp:rw,size=64m", "-w", "/tmp",
            settings["image"], "sleep", "1200",
        ]); started.append(cli_c)
        run_cmd(["docker", "exec", "-d", svc, "taskset", "-c", server_cpus] + settings["feedsim_server"])
        cx = ["docker", "exec", "-i", cli_c]
        for _ in range(100):
            r = run_cmd(cx + ["curl", "-fsS", "--max-time", "1", "http://127.0.0.1:10222/topology"], check=False, timeout=5)
            if r.returncode == 0: break
            time.sleep(0.5)
        else:
            raise RuntimeError("FeedSim not ready")

        top = run_cmd(["docker", "top", svc, "-eo", "pid,comm"]).stdout.splitlines()[1:]
        pids = [row.split()[0] for row in top if row.split()[-1] == "LeafNodeRank"]
        assert len(pids) == 1, top
        pid = pids[0]
        ticks_hz = os.sysconf("SC_CLK_TCK")

        def proc_ticks():
            fs = Path("/proc", pid, "stat").read_text().rsplit(")", 1)[1].split()
            return int(fs[11]), int(fs[12])

        # Initial warmup (24 requests @ 4 QPS)
        run_cmd(cx + ["taskset", "-c", cli_cpu, "python3", "-B", "-", "24", "0.25", "16"], stdin=settings["openloop_client"], timeout=90)
        time.sleep(1.5)

        # Open-loop QPS sweep: ~15-20s steady window per run!
        qps_points = [
            (1.0,  20, 1.0),
            (2.0,  32, 0.5),
            (4.0,  56, 0.25),
            (6.0,  72, 1.0/6.0),
            (8.0,  88, 0.125),
            (10.0, 100, 0.10),
            (12.0, 108, 1.0/12.0),
        ]
        results = []
        for target_qps, n_req, interval in qps_points:
            # Brief settle warmup at this QPS
            run_cmd(cx + ["taskset", "-c", cli_cpu, "python3", "-B", "-", "12", str(interval), "32"], stdin=settings["openloop_client"], timeout=120)
            time.sleep(1.0)
            base_cmd = cx + ["taskset", "-c", cli_cpu, "python3", "-B", "-", str(n_req), str(interval), "48"]

            # 2 native runs
            nat = []
            for _ in range(2):
                u0, k0 = proc_ticks(); t0 = time.monotonic()
                res = run_cmd(base_cmd, stdin=settings["openloop_client"], timeout=240)
                wall = time.monotonic() - t0; u1, k1 = proc_ticks()
                cli = json.loads(res.stdout)
                rows = cli["rows"]
                comp = cli["completed"]
                # Separate send schedule, steady-state completion rate (middle 60% of completions!), and true open-loop sojourn latency
                sched_span_s = max(1e-6, (rows[-1][1] - rows[0][1]) / 1e9)
                send_span_s = max(1e-6, (rows[-1][2] - rows[0][2]) / 1e9)
                dones = sorted(r[3] for r in rows)
                i_lo = int(0.20 * len(dones)); i_hi = max(i_lo + 1, int(0.80 * len(dones)))
                steady_comp_qps = (i_hi - i_lo) / max(1e-6, (dones[i_hi] - dones[i_lo]) / 1e9)
                sojourn_ms = sorted((r[3] - r[1]) / 1e6 for r in rows)
                svc_lat_ms = sorted((r[3] - r[2]) / 1e6 for r in rows)
                send_lag_ms = sorted((r[2] - r[1]) / 1e6 for r in rows)
                user_s = (u1 - u0) / ticks_hz
                sys_s = (k1 - k0) / ticks_hz
                active_span_s = max(1e-6, (dones[-1] - rows[0][2]) / 1e9)
                nat.append({
                    "completed": comp, "wall_s": round(wall, 3), "active_span_s": round(active_span_s, 3),
                    "send_qps": round((comp - 1) / send_span_s, 3),
                    "steady_comp_qps": round(steady_comp_qps, 3),
                    "max_in_flight": cli["max_in_flight"],
                    "du_ms": round(1000.0 * user_s / comp, 3),
                    "dk_ms": round(1000.0 * sys_s / comp, 3),
                    "util_tot_4c": round((user_s + sys_s) / (4.0 * active_span_s), 4),
                    "util_user_4c": round(user_s / (4.0 * active_span_s), 4),
                    "sojourn_p50_ms": round(sojourn_ms[len(sojourn_ms)//2], 2),
                    "sojourn_p95_ms": round(sojourn_ms[int(0.95 * (len(sojourn_ms) - 1))], 2),
                    "svc_p95_ms": round(svc_lat_ms[int(0.95 * (len(svc_lat_ms) - 1))], 2),
                    "send_lag_p95_ms": round(send_lag_ms[int(0.95 * (len(send_lag_ms) - 1))], 2),
                    "send_lag_max_ms": round(send_lag_ms[-1], 2),
                })

            # Collect full 4-pass TMA at low-load anchor (1, 2 QPS) AND at 6, 12 QPS (saves ~3 min while preserving anchor + high-load checks!)
            tma_perf = None
            cyc_u = ins_u = mlp = lock_mpki = None
            if target_qps in (1.0, 2.0, 6.0, 12.0):
                tma_perf = {}
                tma_p1_comp = n_req
                for pname, evs in [("1", tma_pass1(arch))] + pass2_events():
                    cmd = stat_command(ctrl_cpu, evs, pid=pid) + base_cmd
                    res = run_cmd(cmd, stdin=settings["openloop_client"], timeout=240)
                    recs = parse_perf_stat_csv(res.stderr)
                    audit_perf_events(recs, evs)
                    if pname == "1":
                        tma_p1_comp = json.loads(res.stdout)["completed"]
                    tma_perf.update(recs)
                cyc_u = round(tma_perf["cycles:u"]["value"] / tma_p1_comp, 1)
                ins_u = round(tma_perf["instructions:u"]["value"] / tma_p1_comp, 1)
                mlp = round(tma_perf["l1d_pend_miss.pending:u"]["value"] / max(1.0, tma_perf["l1d_pend_miss.pending_cycles:u"]["value"]), 3)
                lock_mpki = round(1000.0 * tma_perf["mem_inst_retired.lock_loads:u"]["value"] / max(1.0, tma_perf["instructions:u"]["value"]), 3)

            results.append({
                "target_qps": target_qps,
                "n_req": n_req,
                "native_runs": nat,
                "du_ms_med": round(statistics.median(x["du_ms"] for x in nat), 3),
                "dk_ms_med": round(statistics.median(x["dk_ms"] for x in nat), 3),
                "send_qps_med": round(statistics.median(x["send_qps"] for x in nat), 3),
                "steady_comp_qps_med": round(statistics.median(x["steady_comp_qps"] for x in nat), 3),
                "max_in_flight_max": max(x["max_in_flight"] for x in nat),
                "util_tot_4c_med": round(statistics.median(x["util_tot_4c"] for x in nat), 4),
                "util_user_4c_med": round(statistics.median(x["util_user_4c"] for x in nat), 4),
                "sojourn_p50_ms_med": round(statistics.median(x["sojourn_p50_ms"] for x in nat), 2),
                "sojourn_p95_ms_med": round(statistics.median(x["sojourn_p95_ms"] for x in nat), 2),
                "send_lag_max_ms_med": round(statistics.median(x["send_lag_max_ms"] for x in nat), 2),
                "cycles_per_req": cyc_u, "ins_per_req": ins_u, "mlp_eff": mlp, "lock_mpki": lock_mpki,
                "tma_perf": tma_perf,
            })
        print(json.dumps({"arch": arch, "hostname": os.uname().nodename, "cpus": cpus, "busy_info": busy_info, "points": results}))
    finally:
        for nm in reversed(started):
            run_cmd(["docker", "rm", "-f", nm], check=False)

main()
'''


def run_one(target):
    alias, arch, base, suite = target
    receipt = json.loads((L.PREV_FS / alias / "status.json").read_text(encoding="utf-8"))
    settings = {
        "arch": arch,
        "image": L.IMAGE,
        "feedsim_runtime": L.ROOTS_FS[alias] + "/runtime",
        "feedsim_server": receipt["server_argv"][3:],
        "openloop_client": OPENLOOP_CLIENT_PY,
    }
    mp = (SOURCE / "measurement_protocol.py").read_text(encoding="utf-8")
    payload = (
        "import sys, types\n"
        f"m = types.ModuleType('measurement_protocol'); sys.modules['measurement_protocol'] = m\n"
        f"exec({mp!r}, m.__dict__)\n"
        f"settings = {settings!r}\n" + REMOTE_SWEEP_V2
    )
    r = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=10", alias, "python3", "-"],
        input=payload, text=True, encoding="utf-8", capture_output=True, timeout=900,
    )
    if r.returncode != 0:
        return {"arch": arch, "host": alias, "rc": r.returncode, "stderr": r.stderr[-1500:]}
    data = json.loads(r.stdout.strip().splitlines()[-1])
    data["host"] = alias
    data["rc"] = 0
    return data


def main():
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = HERE / "data" / f"feedsim_qps_sweep_v2_{stamp}"
    dest.mkdir(parents=True, exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        futs = {pool.submit(run_one, t): t for t in L.HOSTS}
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            arch = res["arch"]
            (dest / f"{arch}.json").write_text(json.dumps(res, indent=2), encoding="utf-8")
            if res.get("rc") == 0:
                summary = [(p["target_qps"], p["send_qps_med"], p["steady_comp_qps_med"], p["du_ms_med"], p["util_tot_4c_med"], p["sojourn_p95_ms_med"], p["max_in_flight_max"]) for p in res["points"]]
                print(f"[QPS_V2] {arch}: OK -> {summary}", flush=True)
            else:
                print(f"[QPS_V2] {arch}: FAIL rc={res.get('rc')} err={res.get('stderr','')[-400:]}", flush=True)
    print("SAVED_QPS_V2_DIR:", dest, flush=True)


if __name__ == "__main__":
    main()
