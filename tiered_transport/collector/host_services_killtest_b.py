"""Run Kill Test B (FeedSim, VideoTranscode AV1/AVX2, LangChain Agent) over SSH on SPR/ICX/SKX.

Measures for each real multi-core service on 4 verified idle non-isolated NUMA 1 physical cores:
1. Native ground-truth user CPU ms/unit (D_u), kernel CPU ms/unit (D_k), wall time (3 repeats)
2. TMA L1-L2 + L1/L2/L3 load hits + branch mispredicts + effective frequency (perf stat on pinned cores)
3. Dual-Coprime-PEBS (period=3988 & 4007) grouped by thread-role (comm) -> both Data WSS and Code WSS!
4. Exact profiling overhead (TMA vs Native, Dual-PEBS vs Native)
"""
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time
import uuid


def run_cmd(args, stdin=None, timeout=240, check=True):
    res = subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=timeout)
    evidence = globals().get("settings", {}).get("evidence_dir")
    if evidence and "perf" in args:
        folder = Path(evidence) / "commands"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / (str(time.time_ns()) + ".json")).write_text(json.dumps({
            "argv":args,"rc":res.returncode,"stdout":res.stdout,"stderr":res.stderr}, indent=2))
    if check and res.returncode != 0:
        raise RuntimeError(f"cmd failed ({res.returncode}): {args}\nSTDERR:\n{res.stderr[-1500:]}\nSTDOUT:\n{res.stdout[-500:]}")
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
    t0 = cpu_times()
    time.sleep(1.5)
    t1 = cpu_times()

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
        raise RuntimeError(f"insufficient idle NUMA1 physical cores: {cands[:count + 2]}")
    return [c for _, c in cands[:count]], cands[:count]


from measurement_protocol import (
    parse_perf_stat_csv, audit_perf_events, pebs_command, pass2_events,
    stat_command, container_cpu_reader, parse_short_pt_simd_license, compute_aba_overhead,
)


def get_container_perf_cgroup(container_name):
    pid = run_cmd(["docker", "inspect", "--format", "{{.State.Pid}}", container_name]).stdout.strip()
    lines = Path("/proc", pid, "cgroup").read_text().splitlines()
    cg = next((l.split(":", 2)[2] for l in lines if ":perf_event:" in l), None)
    if cg is None:
        cg = next((l.split(":", 2)[2] for l in lines if l.startswith("0::")), "/")
    return cg


def count_perf_events(ev_str):
    return len([x for x in ev_str.replace("{", "").replace("}", "").split(",") if x.strip()])


def tma_event_list_pass1(arch):
    """Pass 1: 100% ZERO-MULTIPLEXING Core TMA counters on SPR (6w), ICX (5w raw), SKX (4w raw).
    Avoids Linux 5.15 ICX PERF_METRICS :u erratum AND SKX012 uops_retired.retire_slots multiplexing undercount!
    """
    if arch == "SPR":
        return "{slots:u,topdown-retiring:u,topdown-fe-bound:u,topdown-be-bound:u,topdown-bad-spec:u,topdown-mem-bound:u},cycles:u,instructions:u,task-clock,int_vec_retired.256bit:u"
    elif arch == "ICX":
        return "cycles:u,instructions:u,task-clock,uops_issued.any:u,uops_retired.slots:u,idq_uops_not_delivered.core:u,int_misc.recovery_cycles:u,topdown.backend_bound_slots:u,cycle_activity.stalls_total:u,cycle_activity.stalls_mem_any:u"
    else:  # SKX 4-wide (<= 6 prog events -> 100% zero-multiplexing!)
        return "cycles:u,instructions:u,task-clock,uops_issued.any:u,uops_retired.retire_slots:u,idq_uops_not_delivered.core:u,int_misc.recovery_cycles:u,cycle_activity.stalls_total:u,cycle_activity.stalls_mem_any:u"


def record_stat(extra, result, events, pass_name):
    records = parse_perf_stat_csv(result.stderr)
    extra.setdefault("tma_passes", []).append({"pass":pass_name,"events":events,
        "raw_csv":result.stderr,"client_stdout":result.stdout,"records":records})
    audit_perf_events(records, events)
    extra.setdefault("tma_perf", {}).update(records)




def parse_pebs_by_role(data_path):
    """Parse Dual-Coprime-PEBS (period=19996 & 20011) into per-comm-role Skew-Aware MRC (Data & Code).

    NOTE: `perf script -F comm,period,ip,addr` prints canonical order: comm | period | ADDR | IP.
    Combines exact empirical hot-line CDF with Good-Turing unseen mass + Lincoln-Petersen tail cardinality!
    """
    from collections import Counter

    sc = run_cmd(
        ["sudo", "-n", "perf", "script", "-i", data_path, "-F", "comm,period,ip,addr"],
        timeout=240,
    )
    DATA_GRID = [16, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1280, 1536, 2048,
                 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536]
    CODE_GRID = [4, 8, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 2048, 4096]

    roles = {}

    def get_role(name):
        r = roles.get(name)
        if r is None:
            r = {"n": 0, "d1": set(), "d2": set(), "dc": Counter(), "c1": set(), "c2": set(), "cc": Counter()}
            roles[name] = r
        return r

    g_d1, g_d2, g_dc = set(), set(), Counter()
    g_c1, g_c2, g_cc = set(), set(), Counter()
    # Windowed temporal-locality accumulators (non-overlapping 2000-sample windows -> prevents streaming smearing)
    WIN_N = 2000
    w_d1, w_d2, w_dc = set(), set(), Counter()
    w_c1, w_c2, w_cc = set(), set(), Counter()
    win_d_cdfs, win_c_cdfs = [], []
    w_cnt = 0
    n_tot = 0

    def summarize_skew_mrc(s1, s2, cnt, grid_kibs):
        u1, u2 = len(s1), len(s2)
        ov = len(s1 & s2)
        lp_lines = (((u1 + 1.0) * (u2 + 1.0)) / (ov + 1.0) - 1.0) if ov >= 2 else None
        tot_n = sum(cnt.values())
        u_obs = len(cnt)
        if tot_n == 0:
            return {"u1": 0, "u2": 0, "ov": 0, "uniq_kib": 0.0, "lp_kib": None, "hit_cdf": {}}
        # Good-Turing unseen probability mass = singletons / N
        singletons = sum(1 for v in cnt.values() if v == 1)
        p_unseen = min(0.98, singletons / tot_n) if lp_lines and lp_lines > u_obs else 0.0
        m_unseen = max(1.0, (lp_lines - u_obs)) if lp_lines else max(1.0, float(u_obs))
        # Sort frequencies descending -> prefix sums give exact hot-line empirical CDF!
        freqs = sorted(cnt.values(), reverse=True)
        pref = [0]
        acc = 0
        for f in freqs:
            acc += f
            pref.append(acc)
        hit_cdf = {}
        for kib in grid_kibs:
            k_lines = int(kib * 16)
            if k_lines <= u_obs:
                h = (1.0 - p_unseen) * (pref[k_lines] / tot_n)
            else:
                h = (1.0 - p_unseen) + p_unseen * min(1.0, (k_lines - u_obs) / m_unseen)
            hit_cdf[str(kib)] = round(min(1.0, max(0.0, h)), 5)
        return {
            "u1": u1, "u2": u2, "ov": ov,
            "uniq_kib": round(u_obs / 16.0, 2),
            "lp_kib": round(lp_lines / 16.0, 2) if lp_lines else None,
            "p_unseen": round(p_unseen, 4),
            "hit_cdf": hit_cdf,
        }

    for row in sc.stdout.splitlines():
        parts = row.split()
        if len(parts) < 4:
            continue
        # Canonical perf script column order for -F comm,period,ip,addr:
        # parts[-3] = period, parts[-2] = ADDR (data), parts[-1] = IP (code)
        try:
            ip = int(parts[-1], 16)
            addr = int(parts[-2], 16)
            per = int(parts[-3])
        except ValueError:
            continue
        comm = " ".join(parts[:-3]).strip() or "unknown"
        sid = 0 if abs(per - 99990) <= abs(per - 100003) else 1
        r = get_role(comm)
        r["n"] += 1
        n_tot += 1
        w_cnt += 1
        if 0 < addr < (1 << 48):
            dcl = addr >> 6
            r["dc"][dcl] += 1
            g_dc[dcl] += 1
            w_dc[dcl] += 1
            if sid == 0:
                r["d1"].add(dcl); g_d1.add(dcl); w_d1.add(dcl)
            else:
                r["d2"].add(dcl); g_d2.add(dcl); w_d2.add(dcl)
        if 0 < ip < (1 << 48):
            ccl = ip >> 6
            r["cc"][ccl] += 1
            g_cc[ccl] += 1
            w_cc[ccl] += 1
            if sid == 0:
                r["c1"].add(ccl); g_c1.add(ccl); w_c1.add(ccl)
            else:
                r["c2"].add(ccl); g_c2.add(ccl); w_c2.add(ccl)
        if w_cnt >= WIN_N:
            if w_dc:
                win_d_cdfs.append(summarize_skew_mrc(w_d1, w_d2, w_dc, DATA_GRID)["hit_cdf"])
            if w_cc:
                win_c_cdfs.append(summarize_skew_mrc(w_c1, w_c2, w_cc, CODE_GRID)["hit_cdf"])
            w_d1, w_d2, w_dc = set(), set(), Counter()
            w_c1, w_c2, w_cc = set(), set(), Counter()
            w_cnt = 0

    def avg_cdfs(cdf_list, fallback):
        if not cdf_list:
            return fallback
        keys = list(cdf_list[0].keys())
        return {k: round(sum(c[k] for c in cdf_list) / len(cdf_list), 5) for k in keys}

    g_data = summarize_skew_mrc(g_d1, g_d2, g_dc, DATA_GRID)
    g_code = summarize_skew_mrc(g_c1, g_c2, g_cc, CODE_GRID)
    role_summary = {}
    for name, r in sorted(roles.items(), key=lambda kv: -kv[1]["n"]):
        role_summary[name] = {
            "n": r["n"],
            "share": round(r["n"] / max(1, n_tot), 4),
            "data": summarize_skew_mrc(r["d1"], r["d2"], r["dc"], DATA_GRID),
            "code": summarize_skew_mrc(r["c1"], r["c2"], r["cc"], CODE_GRID),
        }
    excluded = [name for name in role_summary if name in
                {"irqbalance", "dockerd", "containerd", "containerd-shim", "runc", "go.d.plugin"}]
    if excluded:
        raise RuntimeError("Unexpected host processes in scoped PEBS: " + repr(excluded))
    if n_tot == 0:
        raise RuntimeError("No PEBS samples captured")
    rt_roles = [name for name in role_summary if name.startswith('runc')]
    unres_roles = [name for name in role_summary if name == ':-1' or name.isdigit()]
    return {
        "n_samples": n_tot,
        "container_runtime_roles": rt_roles,
        "container_runtime_share": round(sum(role_summary[nm]["share"] for nm in rt_roles), 5),
        "unresolved_comm_roles": unres_roles,
        "unresolved_comm_share": round(sum(role_summary[nm]["share"] for nm in unres_roles), 5),
        "n_windows": len(win_d_cdfs),
        "global_data": g_data,
        "global_code": g_code,
        "window_data": {"hit_cdf": avg_cdfs(win_d_cdfs, g_data["hit_cdf"])},
        "window_code": {"hit_cdf": avg_cdfs(win_c_cdfs, g_code["hit_cdf"])},
        "roles": role_summary,
    }


def parse_short_pt_btb(data_path, max_branches=400000, symfs=None):
    """Decode a capped branch-target frequency proxy, not an instruction-footprint MRC.
    Retain instruction-decode errors. A stable, matching symfs is needed after exit.
    """
    from collections import Counter

    CODE_GRID = [4, 8, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 2048, 4096]
    stderr_file = open(data_path + '.decode.stderr.log','w+')
    decode_command = ["sudo", "-n", "timeout", "--kill-after=2", "45", "perf", "script", "-i", data_path,
                      "--itrace=be", "-F", "ip,addr"]
    if symfs: decode_command += ['--symfs',str(symfs)]
    proc = subprocess.Popen(decode_command, stdout=subprocess.PIPE, stderr=stderr_file, text=True)
    target_lines = Counter()
    branch_sites = set()
    n_valid = 0
    n_discont = 0
    n_errors = 0
    error_examples = []
    try:
        for row in proc.stdout:
            if 'instruction trace error' in row:
                n_errors += 1
                if len(error_examples)<6:error_examples.append(row.strip())
                continue
            if "=>" not in row:
                continue
            left, right = row.split("=>", 1)
            try:
                src_ip = int(left.strip(), 16)
                dst_ip = int(right.strip(), 16)
            except ValueError:
                continue
            if src_ip == 0 or dst_ip == 0 or src_ip >= (1 << 48) or dst_ip >= (1 << 48):
                n_discont += 1
                continue
            n_valid += 1
            target_lines[dst_ip >> 6] += 1
            branch_sites.add(src_ip)
            if n_valid >= max_branches:
                break
    finally:
        try:
            proc.stdout.close()
        except Exception:
            pass
        if proc.poll() is None:
            run_cmd(["sudo", "-n", "kill", "-TERM", str(proc.pid)], check=False)
            try:
                proc.wait(timeout=10)

            except subprocess.TimeoutExpired:
                run_cmd(["sudo", "-n", "kill", "-KILL", str(proc.pid)], check=False)
                proc.wait(timeout=10)

    stderr_file.flush();stderr_file.seek(0)
    decoder_stderr=stderr_file.read();stderr_file.close()
    metadata={'decode_errors_in_prefix':n_errors,'decode_stderr':decoder_stderr[-3000:],
              'decode_error_examples':error_examples,'symfs':str(symfs) if symfs else None,'branch_limit':max_branches,'prefix_capped':n_valid>=max_branches}

    if n_valid < 500:
        return {"n_branches": n_valid, "n_discont": n_discont, "error": "too_few_decoded_branches",**metadata}

    freqs = sorted(target_lines.values(), reverse=True)
    pref = [0]
    acc = 0
    for f in freqs:
        acc += f
        pref.append(acc)
    u_obs = len(freqs)
    hit_cdf = {}
    for kib in CODE_GRID:
        k_lines = int(kib * 16)
        h = (pref[min(k_lines, u_obs)] / n_valid)
        hit_cdf[str(kib)] = round(min(1.0, max(0.0, h)), 5)
    return {
        "n_branches": n_valid,
        "n_discont": n_discont,
        "discont_rate": round(n_discont / max(1, n_valid + n_discont), 4),
        "unique_code_kib": round(u_obs / 16.0, 2),
        "unique_btb_sites": len(branch_sites),
        "code_hit_cdf": hit_cdf,
        **metadata,
    }


def run_feedsim(arch, cpus, tmp):
    """Run FeedSim 4-core blocking PageRank paced 2 QPS: 3 native cohorts + 1 TMA + 1 Dual-PEBS."""
    server_cpus = ",".join(map(str, cpus[:4]))
    cli_cpu = str(cpus[4])
    ctrl_cpu = str(cpus[5])
    container = "pair-ktb-fs-" + uuid.uuid4().hex[:10]
    dx = ["docker", "exec", "-i", container]
    created = False
    client_created = False
    client_container = container + "-client"
    try:
        run_cmd([
            "docker", "run", "-d", "--rm", "--pull=never", "--network=none", "--read-only",
            "--name", container, "--cpuset-cpus", server_cpus, "--cpuset-mems", "1",
            "--memory", "8g", "--pids-limit", "256", "--user", f"{os.getuid()}:{os.getgid()}",
            "--tmpfs", "/tmp:rw,exec,size=96m", "-w", "/tmp",
            "-e", "OMP_NUM_THREADS=1", "-e", "OPENBLAS_NUM_THREADS=1",
            "-e", "MALLOC_CONF=narenas:20,dirty_decay_ms:5000",
            "-v", settings["feedsim_runtime"] + ":/DCPerf:ro",
            settings["image"], "sleep", "1800",
        ])
        created = True
        run_cmd([
            "docker", "run", "-d", "--rm", "--pull=never", "--network", "container:" + container,
            "--name", client_container, "--cpuset-cpus", cli_cpu, "--cpuset-mems", "1",
            "--memory", "512m", "--read-only", "--tmpfs", "/tmp:rw,size=64m",
            settings["image"], "sleep", "1800",
        ])
        client_created = True
        cx = ["docker", "exec", "-i", client_container]
        run_cmd(["docker", "exec", "-d", container, "taskset", "-c", server_cpus] + settings["feedsim_server"])
        for _ in range(100):
            r = run_cmd(dx + ["curl", "-fsS", "--max-time", "1", "http://127.0.0.1:10222/topology"], check=False, timeout=5)
            if r.returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("FeedSim not ready")

        top = run_cmd(["docker", "top", container, "-eo", "pid,comm"]).stdout.splitlines()[1:]
        pids = [row.split()[0] for row in top if row.split()[-1] == "LeafNodeRank"]
        assert len(pids) == 1, top
        pid = pids[0]
        fs_cg = get_container_perf_cgroup(container)
        ticks_hz = os.sysconf("SC_CLK_TCK")

        def proc_ticks():
            fs = Path("/proc", pid, "stat").read_text().rsplit(")", 1)[1].split()
            return int(fs[11]), int(fs[12])

        def per_role_ticks():
            roles = {}
            task_dir = Path("/proc", pid, "task")
            for td in task_dir.iterdir():
                try:
                    raw = (td / "stat").read_text()
                    comm = raw[raw.find("(") + 1:raw.rfind(")")]
                    fs = raw.rsplit(")", 1)[1].split()
                    ut, st = int(fs[11]), int(fs[12])
                    roles[comm] = [roles.get(comm, [0, 0])[0] + ut, roles.get(comm, [0, 0])[1] + st]
                except OSError:
                    pass
            return roles

        # Warmup 24 requests @ 2 QPS + settle
        run_cmd(cx + ["taskset", "-c", cli_cpu, "python3", "-B", "-", "4", "24", "0.5"], stdin=settings["feedsim_client"], timeout=60)
        time.sleep(1.5)

        def run_cohort(mode, count=16):
            base_cmd = cx + ["taskset", "-c", cli_cpu, "python3", "-B", "-", "4", str(count), "0.5"]
            data_path = os.path.join(tmp, f"fs_pebs_{uuid.uuid4().hex[:6]}.data")
            import resource as _res
            ru0 = _res.getrusage(_res.RUSAGE_CHILDREN)
            u0, k0 = proc_ticks()
            r0 = per_role_ticks()
            t0 = time.monotonic()
            extra = {}
            try:
                if mode == "native":
                    res = run_cmd(base_cmd, stdin=settings["feedsim_client"], timeout=90)
                elif mode == "tma":
                    cmd = [
                        "sudo", "-n", "env", "LC_ALL=C", "taskset", "-c", ctrl_cpu,
                        "perf", "stat", "--no-big-num", "-x", "|", "-p", pid,
                        "-e", tma_event_list_pass1(arch), "--",
                    ] + base_cmd
                    res = run_cmd(cmd, stdin=settings["feedsim_client"], timeout=90)
                    record_stat(extra, res, tma_event_list_pass1(arch), "1")
                elif mode == "pebs":
                    cmd = pebs_command(ctrl_cpu, fs_cg, data_path) + base_cmd
                    res = run_cmd(cmd, stdin=settings["feedsim_client"], timeout=120)
                    extra["pebs_path"] = data_path
                elif mode == "pt":
                    # Short 60ms Intel PT burst during steady-state request handling (decoded while container is alive!)
                    pt_path = os.path.join(tmp, f"fs_pt_{uuid.uuid4().hex[:6]}.data")
                    try:
                        cli_p = subprocess.Popen(base_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                        cli_p.stdin.write(settings["feedsim_client"])
                        cli_p.stdin.close()
                        cli_p.stdin = None
                        time.sleep(1.5)
                        run_cmd([
                            "sudo", "-n", "env", "LC_ALL=C", "taskset", "-c", ctrl_cpu,
                            "perf", "record", "-e", "intel_pt//u", "-m,4M", "-p", pid,
                            "-o", pt_path, "--", "sleep", "0.06",
                        ], timeout=30)
                        extra["pt_path"] = pt_path
                        out_s, err_s = cli_p.communicate(timeout=90)
                        if cli_p.returncode != 0:
                            raise RuntimeError(f"FeedSim pt client failed: {err_s[-500:]}")
                        res = subprocess.CompletedProcess(base_cmd, 0, out_s, err_s)
                    finally:
                        if os.path.exists(pt_path) and not settings.get("evidence_dir"):
                            run_cmd(["sudo", "-n", "rm", "-f", pt_path], check=False)
            finally:
                if os.path.exists(data_path) and not settings.get("evidence_dir"):
                    run_cmd(["sudo", "-n", "rm", "-f", data_path], check=False)
            wall_s = time.monotonic() - t0
            ru1 = _res.getrusage(_res.RUSAGE_CHILDREN)
            host_child_cpu_ms = round(((ru1.ru_utime - ru0.ru_utime) + (ru1.ru_stime - ru0.ru_stime)) * 1000.0, 2)
            u1, k1 = proc_ticks()
            r1 = per_role_ticks()
            if mode == "tma":
                for pass_name, events in pass2_events():
                    cmd2 = stat_command(ctrl_cpu, events, pid=pid) + base_cmd
                    pu, pk = proc_ticks(); pt0 = time.monotonic()
                    res2 = run_cmd(cmd2, stdin=settings["feedsim_client"], timeout=90)
                    qu, qk = proc_ticks(); count2 = json.loads(res2.stdout)["completed"]
                    extra.setdefault("additional_pass_cohorts", []).append({"pass":pass_name,"completed":count2,
                        "du_ms":1000*(qu-pu)/ticks_hz/count2,"dk_ms":1000*(qk-pk)/ticks_hz/count2,"wall_s":time.monotonic()-pt0})
                    record_stat(extra, res2, events, pass_name)
            cli = json.loads(res.stdout)
            comp = cli["completed"]
            du_ms = 1000.0 * (u1 - u0) / ticks_hz / comp
            dk_ms = 1000.0 * (k1 - k0) / ticks_hz / comp
            role_du = {}
            for comm, (ut1, st1) in r1.items():
                ut0, st0 = r0.get(comm, [0, 0])
                if ut1 - ut0 > 0:
                    role_du[comm] = round(1000.0 * (ut1 - ut0) / ticks_hz / comp, 3)
            lats = [row[2] / 1e6 for row in cli["rows"]]
            out_c = {
                "mode": mode, "completed": comp, "wall_s": round(wall_s, 3),
                "du_ms": round(du_ms, 3), "dk_ms": round(dk_ms, 3),
                "mean_lat_ms": round(statistics.mean(lats), 2),
                "host_child_cpu_ms": host_child_cpu_ms,
                "role_du_ms": role_du,
            }
            if "pebs_path" in extra: extra["pebs"] = parse_pebs_by_role(extra["pebs_path"])
            if "pt_path" in extra: extra["pt"] = parse_short_pt_btb(extra["pt_path"])
            out_c.update(extra)
            return out_c

        cohorts = [
            run_cohort("native", 16),
            run_cohort("tma", 16),
            run_cohort("native", 16),
            run_cohort("pebs", 16),
            run_cohort("native", 16),
            run_cohort("pt", 16),
            run_cohort("native", 16),
        ]
        nat_dus = [c["du_ms"] for c in cohorts if c["mode"] == "native"]
        return {
            "native_du_ms_med": statistics.median(nat_dus),
            "native_du_ms_list": nat_dus,
            "aba_overhead_pct": compute_aba_overhead(cohorts),
            "cohorts": cohorts,
        }
    finally:
        if client_created:
            run_cmd(["docker", "rm", "-f", client_container], check=False)
        if created:
            run_cmd(["docker", "rm", "-f", container], check=False)


def prepare_batch_symfs(tmp, container, docker_extra_args):
    """Stable on-disk binary view: /proc/PID/root was not a reliable perf symfs.

    Copy the immutable base image's executable/library directories once per
    batch; bind-mounted build/runtime directories retain their recorded paths.
    Called only after the measured CPU/wall endpoints.
    """
    root=Path(tmp)/'batch-symfs'
    root.mkdir(exist_ok=True)
    if not (root/'image-ready.json').exists():
        for directory in ['/usr/bin','/usr/lib/x86_64-linux-gnu','/usr/lib/python3.10']:
            dest=root/directory.lstrip('/')
            dest.parent.mkdir(parents=True,exist_ok=True)
            run_cmd(['docker','cp','-L',container+':'+directory,str(dest)],timeout=120)
        (root/'lib').symlink_to('usr/lib',target_is_directory=True)
        (root/'image-ready.json').write_text(json.dumps({'image':settings['image'],'container':container}))
    for i,arg in enumerate(docker_extra_args[:-1]):
        if arg!='-v':continue
        origin,mount,*options=docker_extra_args[i+1].split(':')
        if mount not in ['/build','/runtime']:continue
        target=root/mount.lstrip('/')
        if not target.exists():target.symlink_to(origin,target_is_directory=True)
        elif target.resolve()!=Path(origin).resolve():raise RuntimeError('symfs mount collision')
    return root


def run_batch_container_workload(arch, cpus, tmp, name, docker_extra_args, inner_argv, units, verify_fn=None, wrapper_py="python3"):
    """Run a batch container workload (VideoTranscode or Agent) on 4 pinned NUMA1 cores inside a persistent container.
    Uses a persistent in-container Unix-domain-socket runner daemon triggered from the host on ctrl_cpu,
    eliminating per-run `docker exec` / `runc:[2:INIT]` contamination from PMU, PEBS, PT, and cgroup CPU!
    """
    svc_cpus = ",".join(map(str, cpus[:4]))
    ctrl_cpu = str(cpus[5])
    container = f"pair-ktb-{name}-{uuid.uuid4().hex[:8]}"
    ctl_dir = Path(tmp) / f"ctl_{name}_{uuid.uuid4().hex[:6]}"
    ctl_dir.mkdir(parents=True, exist_ok=True)
    sock_host = ctl_dir / "runner.sock"
    daemon_code = (
        "import json, os, resource, socket, subprocess, sys, time\n"
        "sock_path = '/ctl/runner.sock'\n"
        "if os.path.exists(sock_path): os.unlink(sock_path)\n"
        "srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "srv.bind(sock_path)\n"
        "srv.listen(4)\n"
        "argv = json.loads(sys.argv[1])\n"
        "while True:\n"
        "    conn, _ = srv.accept()\n"
        "    try:\n"
        "        cmd = conn.recv(64).decode().strip()\n"
        "        if cmd == 'QUIT':\n"
        "            conn.sendall(b'BYE\\n'); break\n"
        "        ru0 = resource.getrusage(resource.RUSAGE_CHILDREN)\n"
        "        t0 = time.monotonic()\n"
        "        p = subprocess.run(argv, capture_output=True, text=True)\n"
        "        w = time.monotonic() - t0\n"
        "        ru1 = resource.getrusage(resource.RUSAGE_CHILDREN)\n"
        "        msg = json.dumps({'rc': p.returncode, 'wall_s': w,\n"
        "                          'user_s': ru1.ru_utime - ru0.ru_utime,\n"
        "                          'sys_s': ru1.ru_stime - ru0.ru_stime,\n"
        "                          'stderr_tail': p.stderr[-400:]}) + '\\n'\n"
        "        conn.sendall(msg.encode())\n"
        "    finally:\n"
        "        conn.close()\n"
    )
    trigger_script = ctl_dir / "trigger_batch.py"
    trigger_script.write_text(
        "import json, os, socket, sys\n"
        "os.chdir(os.path.dirname(sys.argv[1]))\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "s.connect(os.path.basename(sys.argv[1]))\n"
        "s.sendall(b'RUN\\n')\n"
        "buf = b''\n"
        "while not buf.endswith(b'\\n'):\n"
        "    chunk = s.recv(65536)\n"
        "    if not chunk: break\n"
        "    buf += chunk\n"
        "s.close()\n"
        "txt = buf.decode().strip()\n"
        "print(txt)\n"
        "info = json.loads(txt)\n"
        "sys.exit(int(info.get('rc', 1)))\n"
    )
    created = False
    try:
        run_cmd([
            "docker", "run", "-d", "--rm", "--pull=never", "--network=none", "--read-only",
            "--name", container, "--pids-limit", "192", "--memory", "4g",
            "--cpuset-mems", "1", "--cpuset-cpus", svc_cpus,
            "--user", f"{os.getuid()}:{os.getgid()}", "--tmpfs", "/tmp:rw,size=256m",
            "-v", f"{ctl_dir}:/ctl",
            "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "OPENBLAS_NUM_THREADS=1", "-e", "HOME=/tmp",
        ] + docker_extra_args + [settings["image"], wrapper_py, "-c", daemon_code, json.dumps(inner_argv)])
        created = True
        for _ in range(100):
            if sock_host.exists():
                break
            time.sleep(0.05)
        else:
            logs = run_cmd(["docker", "logs", container], check=False)
            raise RuntimeError(f"batch daemon socket not ready: {logs.stdout[-400:]} {logs.stderr[-400:]}")
        cg = get_container_perf_cgroup(container)
        root_pid = run_cmd(["docker","inspect","--format","{{.State.Pid}}",container]).stdout.strip()
        read_cpu, cpu_clock = container_cpu_reader(root_pid)
        base_trigger = ["taskset", "-c", ctrl_cpu, "python3", str(trigger_script), str(sock_host)]
        native_wall_samples = []

        import resource as _res
        def one_run(mode):
            data_path = os.path.join(tmp, f"{name}_{mode}_{uuid.uuid4().hex[:6]}.data")
            extra = {}
            ru0 = _res.getrusage(_res.RUSAGE_CHILDREN)
            cpu_begin = read_cpu()
            cpu_end = None
            try:
                if mode == "native":
                    res = run_cmd(base_trigger, timeout=240)
                elif mode == "tma":
                    ev1 = tma_event_list_pass1(arch)
                    g1 = ",".join([cg] * count_perf_events(ev1))
                    cmd1 = [
                        "sudo", "-n", "env", "LC_ALL=C", "taskset", "-c", ctrl_cpu,
                        "perf", "stat", "--no-big-num", "-x", "|", "-C", svc_cpus,
                        "-e", ev1, "-G", g1, "--",
                    ] + base_trigger
                    res = run_cmd(cmd1, timeout=240)
                    cpu_end = read_cpu()
                    ru_p1 = _res.getrusage(_res.RUSAGE_CHILDREN)
                    record_stat(extra, res, ev1, "1")
                    for pass_name, events in pass2_events():
                        cmd2 = stat_command(ctrl_cpu, events, cpus=svc_cpus, cgroup=cg) + base_trigger
                        pass_begin = read_cpu()
                        res2 = run_cmd(cmd2, timeout=240)
                        pass_end = read_cpu()
                        info2 = json.loads(res2.stdout.strip().splitlines()[-1])
                        extra.setdefault("additional_pass_cohorts", []).append({"pass":pass_name,"units":units,
                            "du_ms":(pass_end[0]-pass_begin[0])/1e6/units,"dk_ms":(pass_end[1]-pass_begin[1])/1e6/units,"wall_s":info2["wall_s"]})
                        record_stat(extra, res2, events, pass_name)
                elif mode == "pebs":
                    cmd = pebs_command(ctrl_cpu, cg, data_path) + base_trigger
                    res = run_cmd(cmd, timeout=240)
                    extra["pebs_path"] = data_path
                elif mode == "pt":
                    from measurement_protocol import record_short_batch_pt
                    wmed = statistics.median(native_wall_samples)
                    delay1 = max(0.04, 0.22 * wmed)
                    delay2 = max(delay1 + 0.08, 0.58 * wmed) if wmed > 0.35 else None
                    res, extra["pt_control"] = record_short_batch_pt(run_cmd, ctrl_cpu, svc_cpus, cg, data_path, base_trigger, delay1, delay2)
                    extra["pt_path"] = data_path
            finally:
                if os.path.exists(data_path) and not settings.get("evidence_dir"):
                    run_cmd(["sudo", "-n", "rm", "-f", data_path], check=False)
            cpu_end = cpu_end or read_cpu()
            ru_all = _res.getrusage(_res.RUSAGE_CHILDREN)
            host_child_cpu_ms = round(((ru_all.ru_utime - ru0.ru_utime) + (ru_all.ru_stime - ru0.ru_stime)) * 1000.0, 2)
            host_child_cpu_ms_p1 = round(((ru_p1.ru_utime - ru0.ru_utime) + (ru_p1.ru_stime - ru0.ru_stime)) * 1000.0, 2) if mode == "tma" else host_child_cpu_ms
            info = json.loads(res.stdout.strip().splitlines()[-1])
            if mode == "native": native_wall_samples.append(info["wall_s"])
            du_ms = (cpu_end[0]-cpu_begin[0])/1e6/units
            dk_ms = (cpu_end[1]-cpu_begin[1])/1e6/units
            out_r = {
                "mode": mode, "units": units, "wall_s": round(info["wall_s"], 3),
                "du_ms": round(du_ms, 3), "dk_ms": round(dk_ms, 3),
                "child_du_ms": 1000 * info["user_s"] / units,
                "host_child_cpu_ms": host_child_cpu_ms,
                "host_child_cpu_ms_pass1": host_child_cpu_ms_p1,
                "cpu_clock": cpu_clock,
            }
            if verify_fn:
                out_r["verify"] = verify_fn()
            if "pebs_path" in extra: extra["pebs"] = parse_pebs_by_role(extra["pebs_path"])
            if "pt_path" in extra:
                symfs = prepare_batch_symfs(tmp, container, docker_extra_args)
                extra["pt"] = parse_short_pt_btb(extra["pt_path"], symfs=symfs)
                extra["pt_simd"] = parse_short_pt_simd_license(extra["pt_path"], symfs=symfs)
            out_r.update(extra)
            if settings.get("evidence_dir"):
                Path(tmp, f"{name}-cohort-{mode}-{uuid.uuid4().hex[:6]}.json").write_text(json.dumps(out_r,indent=2))
            return out_r

        # Strict interleaved ABA sequence: [N0, tma, N1, pebs, N2, pt, N3]
        runs = [
            one_run("native"),
            one_run("tma"),
            one_run("native"),
            one_run("pebs"),
            one_run("native"),
            one_run("pt"),
            one_run("native"),
        ]
        nat_dus = [r["du_ms"] for r in runs if r["mode"] == "native"]
        return {
            "native_du_ms_med": statistics.median(nat_dus),
            "native_du_ms_list": nat_dus,
            "aba_overhead_pct": compute_aba_overhead(runs),
            "runner_mode": "persistent_unix_socket_zero_runc",
            "runs": runs,
        }
    finally:
        if created:
            run_cmd(["docker", "rm", "-f", container], check=False)


def run_mediawiki(arch, cpus, tmp, ready_root):
    """Run MediaWiki 1.28.0 + HHVM 3.30.12 (4 physical cores) + isolated MySQL 8.0 (1 core) + client (1 core)."""
    fixture = ready_root / "wiki-fixture-1e0a98c987c7"
    archive = fixture / "mediawiki-1.28.0.tar.gz"
    if not archive.is_file():
        return {"skipped": "missing_wiki_fixture"}
    scratch = Path(tmp) / "mw_web"
    scratch.mkdir()
    run_cmd(["tar", "xzf", str(archive), "--strip-components=1", "-C", str(scratch)])
    conf = (fixture / "LocalSettings.php").read_text().replace("__DB_HOST__", "127.0.0.1")
    (scratch / "LocalSettings.php").write_text(conf + "\n$wgCacheDirectory = '/tmp/mw-cache';\n")
    hhvm_img = "sha256:8dcd4769474c313353f726d34770bc42a7069a5efbba5134bf982c37ec4d9bf0"
    mysql_img = "mysql:8.0"

    hhvm_cpus = ",".join(map(str, cpus[:4]))
    db_cpu = str(cpus[4])
    cli_cpu = str(cpus[5])
    tag = uuid.uuid4().hex[:8]
    db_name = f"pair-ktb-mwdb-{tag}"
    svc_name = f"pair-ktb-mw-{tag}"
    started = []

    # 9 valid HTTP-200 URLs (excluding Special:RecentChanges empty 404)
    paths = []
    for url in (fixture / "MediaWikiTarget.urls").read_text().splitlines():
        if "/index.php?" in url:
            p = "/index.php?" + url.split("/index.php?", 1)[1].strip()
            if p not in paths and "Special:RecentChanges" not in p:
                paths.append(p)
    assert len(paths) == 9, paths

    mw_client_code = (
        "import concurrent.futures, json, sys, time, urllib.request\n"
        "paths = json.loads(sys.argv[1])\n"
        "rounds = int(sys.argv[2])\n"
        "lanes = int(sys.argv[3])\n"
        "jobs = [paths[i % len(paths)] for i in range(rounds * len(paths))]\n"
        "def fetch(p):\n"
        "    t0 = time.monotonic()\n"
        "    with urllib.request.urlopen('http://127.0.0.1:8080' + p, timeout=30) as r:\n"
        "        body = r.read()\n"
        "        assert r.status == 200 and len(body) > 500, (p, r.status, len(body))\n"
        "    return (time.monotonic() - t0) * 1000.0\n"
        "with concurrent.futures.ThreadPoolExecutor(max_workers=lanes) as ex:\n"
        "    lats = list(ex.map(fetch, jobs))\n"
        "print(json.dumps({'completed': len(lats), 'mean_lat_ms': sum(lats)/len(lats)}))\n"
    )

    try:
        run_cmd([
            "docker", "run", "-d", "--pull=never", "--network=none", "--name", db_name,
            "--pids-limit", "192", "--cpuset-mems", "1", "--cpuset-cpus", db_cpu, "--memory", "1500m",
            "--tmpfs", "/var/lib/mysql:rw,size=660m",
            "-v", str(fixture / "mw_bench.sql.gz") + ":/docker-entrypoint-initdb.d/wiki.sql.gz:ro",
            "-e", "MYSQL_RANDOM_ROOT_PASSWORD=yes", "-e", "MYSQL_DATABASE=mw_bench",
            "-e", "MYSQL_USER=mw_bench", "-e", "MYSQL_PASSWORD=mw_bench",
            mysql_img, "--default-authentication-plugin=mysql_native_password",
            "--skip-log-bin", "--innodb-buffer-pool-size=96M",
        ])
        started.append(db_name)
        for _ in range(90):
            pr = run_cmd(["docker", "exec", db_name, "mysql", "-h127.0.0.1", "-umw_bench", "-pmw_bench",
                          "-N", "mw_bench", "-e", "select count(*) from page"], check=False, timeout=5)
            if pr.returncode == 0 and pr.stdout.strip().isdigit() and int(pr.stdout.strip()) > 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("MediaWiki DB failed to init")

        run_cmd([
            "docker", "run", "-d", "--pull=never", "--network", "container:" + db_name,
            "--name", svc_name, "--pids-limit", "192", "--cpuset-mems", "1", "--cpuset-cpus", hhvm_cpus,
            "--memory", "1500m", "--user", "www-data",
            "--tmpfs", "/tmp:rw,size=200m,mode=1777", "--tmpfs", "/var/www:rw,size=200m,uid=33,gid=33",
            "-v", str(scratch) + ":/web:ro", "-w", "/web", "--entrypoint", "sh", hhvm_img, "-ec",
            "mkdir -p /tmp/mw-cache; hhvm maintenance/rebuildLocalisationCache.php --lang=en; "
            "exec hhvm -m server -p 8080 -vPidFile=/tmp/hhvm.pid -vServer.SourceRoot=/web -vServer.ThreadCount=4",
        ])
        started.append(svc_name)

        cli_name = f"pair-ktb-mwcli-{tag}"
        run_cmd([
            "docker", "run", "-d", "--rm", "--pull=never", "--network", "container:" + db_name,
            "--name", cli_name, "--cpuset-mems", "1", "--cpuset-cpus", cli_cpu, "--memory", "512m",
            settings["image"], "sleep", "1800",
        ])
        started.append(cli_name)
        cli_base = ["docker", "exec", cli_name, "python3", "-c", mw_client_code, json.dumps(paths)]
        # Wait for HHVM ready
        for _ in range(60):
            pr = run_cmd(cli_base + ["1", "1"], check=False, timeout=20)
            if pr.returncode == 0:
                break
            time.sleep(1)
        else:
            raise RuntimeError("HHVM failed to become ready")

        # Identify main HHVM host PID & container cgroup (100% container-isolated PMU!)
        pid = run_cmd(["docker", "inspect", "--format", "{{.State.Pid}}", svc_name]).stdout.strip()
        assert pid.isdigit() and int(pid) > 0, pid
        mw_cg = get_container_perf_cgroup(svc_name)
        ticks_hz = os.sysconf("SC_CLK_TCK")

        def proc_ticks():
            # Sum user+sys ticks across main hhvm and any children in container
            fs = Path("/proc", pid, "stat").read_text().rsplit(")", 1)[1].split()
            return int(fs[11]) + int(fs[13]), int(fs[12]) + int(fs[14])

        # Warmup HHVM JIT: 6 full passes = 54 requests across 4 lanes
        run_cmd(cli_base + ["6", "4"], timeout=90)
        time.sleep(1.5)

        def run_cohort(mode, rounds=16):
            # 16 rounds x 9 URLs = 144 verified HTTP 200 pages per cohort (~1.5-2.5s steady state)
            import resource as _res
            cmd_cli = cli_base + [str(rounds), "4"]
            data_path = os.path.join(tmp, f"mw_pebs_{uuid.uuid4().hex[:6]}.data")
            ru0 = _res.getrusage(_res.RUSAGE_CHILDREN)
            u0, k0 = proc_ticks()
            t0 = time.monotonic()
            extra = {}
            try:
                if mode == "native":
                    res = run_cmd(cmd_cli, timeout=120)
                elif mode == "tma":
                    ev1 = tma_event_list_pass1(arch)
                    g1 = ",".join([mw_cg] * count_perf_events(ev1))
                    cmd = [
                        "sudo", "-n", "env", "LC_ALL=C", "taskset", "-c", cli_cpu,
                        "perf", "stat", "--no-big-num", "-x", "|", "-C", hhvm_cpus,
                        "-e", ev1, "-G", g1, "--",
                    ] + cmd_cli
                    res = run_cmd(cmd, timeout=120)
                    record_stat(extra, res, tma_event_list_pass1(arch), "1")
                elif mode == "pebs":
                    cmd = pebs_command(cli_cpu, mw_cg, data_path) + cmd_cli
                    res = run_cmd(cmd, timeout=120)
                    extra["pebs_path"] = data_path
                elif mode == "pt":
                    pt_path = os.path.join(tmp, f"mw_pt_{uuid.uuid4().hex[:6]}.data")
                    try:
                        cli_p = subprocess.Popen(cmd_cli, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                        time.sleep(0.35)
                        run_cmd([
                            "sudo", "-n", "env", "LC_ALL=C", "taskset", "-c", cli_cpu,
                            "perf", "record", "-e", "intel_pt//u", "-m,4M", "-p", pid,
                            "-o", pt_path, "--", "sleep", "0.06",
                        ], timeout=30)
                        extra["pt_path"] = pt_path
                        out_s, err_s = cli_p.communicate(timeout=120)
                        if cli_p.returncode != 0:
                            raise RuntimeError(f"MW pt client failed: {err_s[-500:]}")
                        res = subprocess.CompletedProcess(cmd_cli, 0, out_s, err_s)
                    finally:
                        if os.path.exists(pt_path) and not settings.get("evidence_dir"):
                            run_cmd(["sudo", "-n", "rm", "-f", pt_path], check=False)
            finally:
                if os.path.exists(data_path) and not settings.get("evidence_dir"):
                    run_cmd(["sudo", "-n", "rm", "-f", data_path], check=False)
            wall_s = time.monotonic() - t0
            ru1 = _res.getrusage(_res.RUSAGE_CHILDREN)
            host_child_cpu_ms = round(((ru1.ru_utime - ru0.ru_utime) + (ru1.ru_stime - ru0.ru_stime)) * 1000.0, 2)
            u1, k1 = proc_ticks()
            cli_info = json.loads(res.stdout.strip().splitlines()[-1])
            if mode == "tma":
                for pass_name, events in pass2_events():
                    cmd2 = stat_command(cli_cpu, events, cpus=hhvm_cpus, cgroup=mw_cg) + cmd_cli
                    pu, pk = proc_ticks(); pt0 = time.monotonic()
                    res2 = run_cmd(cmd2, timeout=120)
                    qu, qk = proc_ticks(); count2 = json.loads(res2.stdout.strip().splitlines()[-1])["completed"]
                    extra.setdefault("additional_pass_cohorts", []).append({"pass":pass_name,"completed":count2,
                        "du_ms":1000*(qu-pu)/ticks_hz/count2,"dk_ms":1000*(qk-pk)/ticks_hz/count2,"wall_s":time.monotonic()-pt0})
                    record_stat(extra, res2, events, pass_name)
            comp = cli_info["completed"]
            du_ms = 1000.0 * (u1 - u0) / ticks_hz / comp
            dk_ms = 1000.0 * (k1 - k0) / ticks_hz / comp
            out_c = {
                "mode": mode, "completed": comp, "wall_s": round(wall_s, 3),
                "du_ms": round(du_ms, 3), "dk_ms": round(dk_ms, 3),
                "mean_lat_ms": round(cli_info["mean_lat_ms"], 2),
                "host_child_cpu_ms": host_child_cpu_ms,
            }
            if "pebs_path" in extra: extra["pebs"] = parse_pebs_by_role(extra["pebs_path"])
            if "pt_path" in extra: extra["pt"] = parse_short_pt_btb(extra["pt_path"])
            out_c.update(extra)
            return out_c

        cohorts = [
            run_cohort("native", 16),
            run_cohort("tma", 16),
            run_cohort("native", 16),
            run_cohort("pebs", 16),
            run_cohort("native", 16),
            run_cohort("pt", 16),
            run_cohort("native", 16),
        ]
        nat_dus = [c["du_ms"] for c in cohorts if c["mode"] == "native"]
        return {
            "native_du_ms_med": statistics.median(nat_dus),
            "native_du_ms_list": nat_dus,
            "aba_overhead_pct": compute_aba_overhead(cohorts),
            "cohorts": cohorts,
        }
    finally:
        for nm in reversed(started):
            run_cmd(["docker", "rm", "-vf", nm], check=False)


def main():
    arch = settings["arch"]
    cpus, busy_info = pick_idle_numa1_cpus(7)
    out = {
        "arch": arch,
        "hostname": os.uname().nodename,
        "cpus": cpus,
        "busy_info": busy_info,
        "workloads": {},
    }
    work_root = Path(settings["work_root"])
    work_root.mkdir(parents=True, exist_ok=True)
    import contextlib
    output_dir = work_root / (settings.get("run_id", "clean") + "-" + uuid.uuid4().hex[:8])
    output_dir.mkdir()
    settings["evidence_dir"] = str(output_dir)
    out["evidence_dir"] = str(output_dir)
    with contextlib.nullcontext(str(output_dir)) as tmp:
        def checkpoint():
            (output_dir / "partial-results.json").write_text(json.dumps(out, indent=2))
        def collect(name, action):
            if settings.get("only_workloads") and name not in settings["only_workloads"]:
                return
            out["active_workload"] = name
            checkpoint()
            try:
                out["workloads"][name] = action()
            except Exception as exc:
                import traceback
                out["workloads"][name] = {"failed":True,"error":str(exc),"traceback":traceback.format_exc()}
            out["active_workload"] = None
            checkpoint()
        checkpoint()
        # 1. FeedSim 4-core paced 2 QPS
        collect("feedsim_2qps", lambda: run_feedsim(arch, cpus, tmp))

        checkpoint()

        # 2. VideoTranscode (SVT-AV1 120 frames 640x360, lp=4): BOTH native ISA and pinned AVX2!
        suite = Path(settings["dcperf_suite"])
        ffbuild = suite / "benchmarks/video_transcode_bench/ffmpeg_build"
        vdir = Path(tmp) / "video"
        vdir.mkdir()
        clip = vdir / "clip.y4m"
        w, h, nframes = 640, 360, 120
        with clip.open("wb") as f:
            f.write(f"YUV4MPEG2 W{w} H{h} F24:1 Ip A1:1 C420jpeg\n".encode())
            row_cache = [bytes((16 + ((x + y) % 200) for x in range(w))) for y in range(h)]
            for fr in range(nframes):
                f.write(b"FRAME\n")
                shift = (5 * fr) % h
                for y in range(h):
                    f.write(row_cache[(y + shift) % h])
                f.write(bytes([96 + fr % 32]) * (w * h // 4))
                f.write(bytes([160 - fr % 32]) * (w * h // 4))

        def v_verify():
            ivf = vdir / "out.ivf"
            return {"ivf_bytes": ivf.stat().st_size if ivf.exists() else 0}

        v_docker = [
            "-v", f"{ffbuild}:/build:ro", "-v", f"{vdir}:/work", "-w", "/work",
            "-e", "LD_LIBRARY_PATH=/build/lib",
        ]
        collect("video_av1_native", lambda: run_batch_container_workload(
            arch, cpus, tmp, "video_nat", v_docker,
            ["/build/bin/ffmpeg", "-hide_banner", "-v", "error", "-nostdin", "-y",
             "-i", "clip.y4m", "-c:v", "libsvtav1", "-preset", "8", "-crf", "32",
             "-svtav1-params", "lp=4", "-f", "ivf", "out.ivf"],
            units=nframes, verify_fn=v_verify,
        ))
        checkpoint()
        collect("video_av1_avx2", lambda: run_batch_container_workload(
            arch, cpus, tmp, "video_avx2", v_docker,
            ["/build/bin/ffmpeg", "-hide_banner", "-v", "error", "-nostdin", "-y",
             "-i", "clip.y4m", "-c:v", "libsvtav1", "-preset", "8", "-crf", "32",
             "-svtav1-params", "lp=4:asm=avx2", "-f", "ivf", "out.ivf"],
            units=nframes, verify_fn=v_verify,
        ))

        checkpoint()

        # 3. LangChain Scripted Agent (6 tasks, 2 tool workers, 4 cores)
        ready_root = Path(settings["readiness_root"])
        runtimes = sorted(ready_root.glob("runtime-*"))
        if runtimes:
            rt = runtimes[-1]
            adir = Path(tmp) / "agent_out"
            adir.mkdir()
            a_docker = [
                "-v", f"{rt}:/runtime:ro", "-v", f"{adir}:/out", "-w", "/out",
                "-e", "PYTHONHOME=/runtime/python", "-e", "LD_LIBRARY_PATH=/runtime/python/lib",
                "-e", "PYTHONPATH=/runtime/site", "-e", "LANGSMITH_TRACING=false",
            ]
            collect("agent_langchain", lambda: run_batch_container_workload(
                arch, cpus, tmp, "agent", a_docker,
                ["/runtime/python/bin/python3.11", "/runtime/app/runners/run_langchain.py",
                 "--config", "/runtime/app/configs/offline.json", "--backend", "scripted",
                 "--tasks", "6", "--warmup", "1", "--tool-workers", "2", "--repeats", "1", "--out", "/out"],
                units=6, wrapper_py="/runtime/python/bin/python3.11",
            ))

        checkpoint()

        # 4. MediaWiki 1.28.0 (HHVM 3.30.12 on 4 cores, MySQL 8.0 isolated on 1 core, client on 1 core)
        collect("mediawiki_hhvm", lambda: run_mediawiki(arch, cpus, tmp, ready_root))

        checkpoint()
        from django_adapter import run_django
        for interpreter in ["cinder_jit", "cpython"]:
            collect("django_" + interpreter, lambda: run_django(arch, cpus, tmp, settings, globals(), interpreter))
            checkpoint()
        (output_dir / "results.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out))


if __name__ == "__main__":
    main()
