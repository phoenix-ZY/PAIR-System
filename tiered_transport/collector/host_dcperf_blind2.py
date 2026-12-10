"""Host-side pubv3-protocol collector for the 2 unseen Meta DCPerf (ISCA '25) blind-test families:
  1. tao_bench   (DCPerf #5: Memcached-based TAO social graph read-through cache + Memtier client)
  2. spark_bench (DCPerf #6: Apache Spark 4.1.2 / OpenJDK 21 SQL FULL OUTER JOIN + UNION ALL in tmpfs)

Maintains 100% identical measurement hygiene to pubv3:
  - 4 idle physical cores on NUMA1 for service container; independent cores for client & perf controller
  - Zero-runc persistent service containers (Unix socket trigger for Spark; separate client container for TaoBench)
  - 4-Pass 100% zero-multiplexing hardware PMU (strict audit_perf_events gate)
  - Dual-Coprime-PEBS (99990 & 100003) scoped strictly to service cgroup
  - Short FIFO-ACK dual-burst Intel PT (2 x 50ms) + causal 1ms state machine
  - Strict interleaved 7-cohort ABA sequence [N0, tma, N1, pebs, N2, pt, N3]
"""
import json
import os
from pathlib import Path
import re
import resource
import statistics
import subprocess
import time
import uuid

from measurement_protocol import (
    audit_perf_events,
    compute_aba_overhead,
    container_cpu_reader,
    parse_perf_stat_csv,
    parse_short_pt_simd_license,
    pass2_events,
    pebs_command,
    record_short_batch_pt,
    stat_command,
)


def run_cmd(args, stdin=None, timeout=300, check=True):
    res = subprocess.run(args, input=stdin, text=True, capture_output=True, timeout=timeout)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"cmd failed ({res.returncode}): {args}\nSTDERR:\n{res.stderr[-1500:]}\nSTDOUT:\n{res.stdout[-500:]}"
        )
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


def pick_idle_numa1_cpus(count=7):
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
    if arch == "SPR":
        return "{slots:u,topdown-retiring:u,topdown-fe-bound:u,topdown-be-bound:u,topdown-bad-spec:u,topdown-mem-bound:u},cycles:u,instructions:u,task-clock,int_vec_retired.256bit:u"
    elif arch == "ICX":
        return "cycles:u,instructions:u,task-clock,uops_issued.any:u,uops_retired.slots:u,idq_uops_not_delivered.core:u,int_misc.recovery_cycles:u,topdown.backend_bound_slots:u,cycle_activity.stalls_total:u,cycle_activity.stalls_mem_any:u"
    else:
        return "cycles:u,instructions:u,task-clock,uops_issued.any:u,uops_retired.retire_slots:u,idq_uops_not_delivered.core:u,int_misc.recovery_cycles:u,cycle_activity.stalls_total:u,cycle_activity.stalls_mem_any:u"


def record_stat(extra, result, events, pass_name, completed_units=None):
    records = parse_perf_stat_csv(result.stderr)
    entry = {
        "pass": pass_name,
        "events": events,
        "raw_csv": result.stderr,
        "records": records,
    }
    if completed_units is not None:
        entry["units"] = completed_units
    extra.setdefault("tma_passes", []).append(entry)
    # Enforce STRICT 100.0% zero-multiplexing gate on EVERY hardware PMU counter;
    # for software task-clock in cgroup mode (unused by prediction model), allow >=95% while preserving exact run_pct.
    hw_events = ",".join([e for e in events.split(",") if e.strip().strip("{}") != "task-clock"])
    audit_perf_events(records, hw_events)
    if "task-clock" in records:
        tc = records["task-clock"]
        if tc["value"] is None or tc["run_pct"] is None or tc["run_pct"] < 95.0:
            raise RuntimeError(f"Software task-clock gate failed: {tc}")
    extra.setdefault("tma_perf", {}).update(records)


def parse_pebs_by_role(data_path):
    from collections import Counter

    sc = run_cmd(["sudo", "-n", "perf", "script", "-i", data_path, "-F", "comm,period,ip,addr"], timeout=240)
    DATA_GRID = [
        16, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1280, 1536, 2048,
        3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152, 65536,
    ]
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
        singletons = sum(1 for v in cnt.values() if v == 1)
        p_unseen = min(0.98, singletons / tot_n) if lp_lines and lp_lines > u_obs else 0.0
        m_unseen = max(1.0, (lp_lines - u_obs)) if lp_lines else max(1.0, float(u_obs))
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
            r["dc"][dcl] += 1; g_dc[dcl] += 1; w_dc[dcl] += 1
            if sid == 0:
                r["d1"].add(dcl); g_d1.add(dcl); w_d1.add(dcl)
            else:
                r["d2"].add(dcl); g_d2.add(dcl); w_d2.add(dcl)
        if 0 < ip < (1 << 48):
            ccl = ip >> 6
            r["cc"][ccl] += 1; g_cc[ccl] += 1; w_cc[ccl] += 1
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
    excluded = [name for name in role_summary if name in {"irqbalance", "dockerd", "containerd", "containerd-shim", "runc", "go.d.plugin"}]
    if excluded:
        raise RuntimeError("Unexpected host processes in scoped PEBS: " + repr(excluded))
    if n_tot == 0:
        raise RuntimeError("No PEBS samples captured")
    rt_roles = [name for name in role_summary if name.startswith("runc")]
    rt_share = round(sum(role_summary[name]["share"] for name in rt_roles), 4)
    return {
        "n_samples": n_tot,
        "container_runtime_roles": rt_roles,
        "container_runtime_share": rt_share,
        "global_data": g_data,
        "global_code": g_code,
        "window_data": {"n_windows": len(win_d_cdfs), "hit_cdf": avg_cdfs(win_d_cdfs, g_data["hit_cdf"])},
        "window_code": {"n_windows": len(win_c_cdfs), "hit_cdf": avg_cdfs(win_c_cdfs, g_code["hit_cdf"])},
        "roles": role_summary,
    }


def parse_tao_client_ops(stdout_txt, stderr_txt):
    m_ops = re.findall(r"(\d+)\s+ops,", (stderr_txt or "") + "\n" + (stdout_txt or ""))
    m_tot = re.search(r"Totals\s+([0-9.]+)\s+([0-9.]+)", stdout_txt or "")
    ops_s = float(m_tot.group(1)) if m_tot else 0.0
    tot_ops = int(m_ops[-1]) if m_ops else 0
    return tot_ops, ops_s


def run_tao_bench(arch, cpus, tmp):
    """Meta DCPerf #5: TaoBench (Memcached-based TAO server on 4 NUMA1 cores, Memtier client on 2 separate cores)."""
    svc_cpus = ",".join(map(str, cpus[:4]))
    cli_cpus = ",".join(map(str, cpus[4:6]))
    ctrl_cpu = str(cpus[6])
    tb_dir = str(Path(settings["dcperf_suite"]) / "benchmarks" / "tao_bench")
    port = 11295
    srv = f"pair-blind-taobench-srv-{uuid.uuid4().hex[:6]}"
    cli = f"pair-blind-taobench-cli-{uuid.uuid4().hex[:6]}"
    ext = (
        "lru_crawler,tao_it_gen_file=/tb/leader_sizes.json,tao_max_item_size=65536,"
        "tao_gen_payload=0,tao_slow_dispatchers=1,tao_num_slow_threads=2,tao_max_slow_reqs=1024,"
        "tao_worker_sleep_ns=100,tao_dispatcher_sleep_ns=100,tao_slow_sleep_ns=100,"
        "tao_slow_path_sleep_us=0,tao_compress_items=1,tao_stats_sleep_ms=2000,"
        "tao_slow_use_semaphore=1,tao_pin_threads=0,tao_smart_nanosleep=1"
    )
    srv_created = False
    cli_created = False
    try:
        run_cmd([
            "docker", "run", "-d", "--rm", "--pull=never", "--name", srv,
            "--cpuset-mems", "1", "--cpuset-cpus", svc_cpus, "--memory", "2g",
            "-v", f"{tb_dir}:/tb:ro", "-e", "LD_LIBRARY_PATH=/tb/build-deps/lib",
            settings["feedsim_image"], "stdbuf", "-oL",
            "/tb/tao_bench_server", "-c", "4096", "-u", "root", "-m", "256", "-t", "4",
            "-B", "binary", "-p", str(port), "-I", "16m", "-l", "127.0.0.1", "-o", ext,
        ])
        srv_created = True
        time.sleep(1.5)
        run_cmd([
            "docker", "run", "-d", "--rm", "--pull=never", "--name", cli,
            "--network", f"container:{srv}",
            "--cpuset-mems", "1", "--cpuset-cpus", cli_cpus, "--memory", "2g",
            "-v", f"{tb_dir}:/tb:ro", "-e", "LD_LIBRARY_PATH=/tb/build-deps/lib",
            settings["feedsim_image"], "sleep", "infinity",
        ])
        cli_created = True

        srv_pid = run_cmd(["docker", "inspect", "--format", "{{.State.Pid}}", srv]).stdout.strip()
        cg = get_container_perf_cgroup(srv)
        read_cpu, cpu_clock = container_cpu_reader(srv_pid)

        cli_exec_base = [
            "docker", "exec", cli,
            "/tb/tao_bench_client", "-s", "127.0.0.1", "-p", str(port), "-P", "memcache_binary",
            "--key-pattern=R:R", "--hide-histogram",
            "--expiry-range=3600-3602", "--data-size-range=16-256", "--ratio=0:1",
            "--key-minimum=1", "--key-maximum=60000", "-t", "2", "--clients=16", "--pipeline=32",
            "--threads-coherence=0", "--clients-coherence=3", "--key-bytes=220", "-4",
        ]

        # Deterministic warmup until hit_rate >= 0.99 (minimum 15s, max 30s)
        warm_hist = []
        for wi in range(2):
            run_cmd(cli_exec_base + ["--test-time=15"], timeout=60)
            logs = run_cmd(["docker", "logs", srv], check=False)
            all_txt = (logs.stdout or "") + "\n" + (logs.stderr or "")
            hrs = re.findall(r"hit_rate\s*=\s*([0-9.]+)", all_txt)
            cits = re.findall(r"curr_it\s*=\s*([0-9.]+M)", all_txt)
            hr = float(hrs[-1]) if hrs else 0.0
            warm_hist.append({"round": wi + 1, "hit_rate": hr, "curr_it": cits[-1] if cits else ""})
            if hr >= 0.99:
                break
        time.sleep(0.5)

        # Fixed total operations per cohort: 2 threads * 16 clients * 180000 = 5,760,000 requests (~5s)
        cohort_cmd = cli_exec_base + ["-n", "180000"]
        native_wall_samples = []

        # Prepare symfs for PT decoding of tao_bench_server
        symfs = Path(tmp) / "taobench_symfs"
        symfs.mkdir(exist_ok=True)
        for d in ["/usr/lib/x86_64-linux-gnu"]:
            dest = symfs / d.lstrip("/")
            if not dest.exists():
                dest.parent.mkdir(parents=True, exist_ok=True)
                run_cmd(["docker", "cp", "-L", f"{srv}:{d}", str(dest)], timeout=120)
        tb_link = symfs / "tb"
        if not tb_link.exists():
            tb_link.symlink_to(tb_dir, target_is_directory=True)

        def one_cohort(mode):
            data_path = os.path.join(tmp, f"tao_{mode}_{uuid.uuid4().hex[:6]}.data")
            extra = {}
            ru0 = resource.getrusage(resource.RUSAGE_CHILDREN)
            cpu_begin = read_cpu()
            cpu_end = None
            t0 = time.monotonic()
            try:
                if mode == "native":
                    res = run_cmd(cohort_cmd, timeout=120)
                elif mode == "tma":
                    ev1 = tma_event_list_pass1(arch)
                    cmd1 = stat_command(ctrl_cpu, ev1, cpus=svc_cpus, cgroup=cg) + cohort_cmd
                    res = run_cmd(cmd1, timeout=120)
                    cpu_end = read_cpu()
                    wall_p1 = time.monotonic() - t0
                    ru_p1 = resource.getrusage(resource.RUSAGE_CHILDREN)
                    ops1, _ = parse_tao_client_ops(res.stdout, res.stderr)
                    kops1 = ops1 / 1000.0
                    record_stat(extra, res, ev1, "1", completed_units=kops1)
                    for pass_name, events in pass2_events():
                        cmd2 = stat_command(ctrl_cpu, events, cpus=svc_cpus, cgroup=cg) + cohort_cmd
                        pb = read_cpu(); pt0 = time.monotonic()
                        res2 = run_cmd(cmd2, timeout=120)
                        pe = read_cpu(); pw = time.monotonic() - pt0
                        ops2, _ = parse_tao_client_ops(res2.stdout, res2.stderr)
                        kops2 = ops2 / 1000.0
                        extra.setdefault("additional_pass_cohorts", []).append({
                            "pass": pass_name, "units": round(kops2, 3),
                            "du_ms": round((pe[0] - pb[0]) / 1e6 / kops2, 4),
                            "dk_ms": round((pe[1] - pb[1]) / 1e6 / kops2, 4),
                            "wall_s": round(pw, 3),
                        })
                        record_stat(extra, res2, events, pass_name, completed_units=kops2)
                elif mode == "pebs":
                    cmd = pebs_command(ctrl_cpu, cg, data_path) + cohort_cmd
                    res = run_cmd(cmd, timeout=180)
                    cpu_end = read_cpu()
                    wall_s = time.monotonic() - t0
                    extra["pebs"] = parse_pebs_by_role(data_path)
                elif mode == "pt":
                    wmed = statistics.median(native_wall_samples) if native_wall_samples else 5.0
                    d1 = max(0.3, 0.25 * wmed)
                    d2 = max(d1 + 0.5, 0.65 * wmed)
                    res, extra["pt_control"] = record_short_batch_pt(
                        run_cmd, ctrl_cpu, svc_cpus, cg, data_path, cohort_cmd, d1, d2
                    )
                    cpu_end = read_cpu()
                    wall_s = time.monotonic() - t0
                    extra["pt_simd"] = parse_short_pt_simd_license(data_path, symfs=str(symfs))
            finally:
                if os.path.exists(data_path):
                    run_cmd(["sudo", "-n", "rm", "-f", data_path], check=False)

            if cpu_end is None:
                cpu_end = read_cpu()
            if mode == "tma":
                wall_final = wall_p1
            elif mode in ("pebs", "pt"):
                wall_final = wall_s
            else:
                wall_final = time.monotonic() - t0
            ru_all = resource.getrusage(resource.RUSAGE_CHILDREN)
            host_child_cpu_ms = round(((ru_all.ru_utime - ru0.ru_utime) + (ru_all.ru_stime - ru0.ru_stime)) * 1000.0, 2)
            host_child_cpu_ms_p1 = round(((ru_p1.ru_utime - ru0.ru_utime) + (ru_p1.ru_stime - ru0.ru_stime)) * 1000.0, 2) if mode == "tma" else host_child_cpu_ms

            tot_ops, ops_s = parse_tao_client_ops(res.stdout, res.stderr)
            if tot_ops < 100000:
                raise RuntimeError(f"TaoBench completed too few ops ({tot_ops}): {res.stdout[-400:]}")
            kops = tot_ops / 1000.0
            if mode == "native":
                native_wall_samples.append(wall_final)
            logs = run_cmd(["docker", "logs", "--tail", "5", srv], check=False)
            hrs = re.findall(r"hit_rate\s*=\s*([0-9.]+)", (logs.stdout or "") + (logs.stderr or ""))
            out = {
                "mode": mode, "units": round(kops, 3), "completed": round(kops, 3),
                "tot_ops": tot_ops, "ops_s": round(ops_s, 1),
                "hit_rate": float(hrs[-1]) if hrs else None,
                "wall_s": round(wall_final, 3),
                "du_ms": round((cpu_end[0] - cpu_begin[0]) / 1e6 / kops, 4),
                "dk_ms": round((cpu_end[1] - cpu_begin[1]) / 1e6 / kops, 4),
                "host_child_cpu_ms": host_child_cpu_ms,
                "host_child_cpu_ms_pass1": host_child_cpu_ms_p1,
                "cpu_clock": cpu_clock,
            }
            out.update(extra)
            return out

        cohorts = [
            one_cohort("native"),
            one_cohort("tma"),
            one_cohort("native"),
            one_cohort("pebs"),
            one_cohort("native"),
            one_cohort("pt"),
            one_cohort("native"),
        ]
        nat_dus = [c["du_ms"] for c in cohorts if c["mode"] == "native"]
        return {
            "native_du_ms_med": round(statistics.median(nat_dus), 4),
            "native_du_ms_list": nat_dus,
            "warmup_history": warm_hist,
            "aba_overhead_pct": compute_aba_overhead(cohorts),
            "cohorts": cohorts,
        }
    finally:
        if cli_created:
            run_cmd(["docker", "rm", "-f", cli], check=False)
        if srv_created:
            run_cmd(["docker", "rm", "-f", srv], check=False)


SPARK_DAEMON_PY = r"""import json, os, socket, sys, time
from pyspark.sql import SparkSession
from pyspark.sql import functions as F

spark = (SparkSession.builder
    .master("local[4]")
    .appName("DCPerfSparkBlind")
    .config("spark.driver.bindAddress", "127.0.0.1")
    .config("spark.driver.host", "127.0.0.1")
    .config("spark.driver.memory", "4g")
    .config("spark.sql.shuffle.partitions", "16")
    .config("spark.local.dir", "/shm_work/local")
    .config("spark.ui.enabled", "false")
    .config("spark.sql.adaptive.enabled", "true")
    .getOrCreate())
spark.sparkContext.setLogLevel("ERROR")

n_rows = 600000
base_d = spark.range(0, n_rows, 1, 8).select(
    F.concat(F.lit("k_"), (F.col("id") % 50000).cast("string")).alias("c8k3"),
    F.when((F.col("id") % 5) == 0, F.lit(105)).when((F.col("id") % 5) == 1, F.lit(127)).otherwise((F.col("id") % 200).cast("int")).alias("cvwqz6MyB1"),
    (F.col("id") * 7 % 100000).cast("bigint").alias("A3nORKj"),
    (F.col("id") % 80000).cast("bigint").alias("RB9"),
    (F.col("id") * 13 % 500000).cast("bigint").alias("YYk8V71j"),
    (F.col("id") * 17 % 900000).cast("bigint").alias("DLqnqUwZ"),
    F.concat(F.lit("tag_"), (F.col("id") % 256).cast("string")).alias("fq7ay"),
    F.when((F.col("id") % 3) != 0, F.lit(1137159934)).otherwise(F.lit(999999)).cast("bigint").alias("FJuZpmHF6Y"),
    ((F.col("id") * 2654435761) % 120000).cast("bigint").alias("r7h"),
)
base_b = spark.range(50000, n_rows + 50000, 1, 8).select(
    F.concat(F.lit("k_"), (F.col("id") % 50000).cast("string")).alias("c8k3"),
    F.when((F.col("id") % 5) == 0, F.lit(105)).when((F.col("id") % 5) == 1, F.lit(127)).otherwise((F.col("id") % 200).cast("int")).alias("cvwqz6MyB1"),
    (F.col("id") * 11 % 100000).cast("bigint").alias("A3nORKj"),
    (F.col("id") % 80000).cast("bigint").alias("RB9"),
    (F.col("id") * 19 % 500000).cast("bigint").alias("YYk8V71j"),
    (F.col("id") * 23 % 900000).cast("bigint").alias("DLqnqUwZ"),
    F.concat(F.lit("tag_"), (F.col("id") % 256).cast("string")).alias("fq7ay"),
    F.when((F.col("id") % 3) != 0, F.lit(1137159934)).otherwise(F.lit(999999)).cast("bigint").alias("FJuZpmHF6Y"),
    ((F.col("id") * 2654435761) % 120000).cast("bigint").alias("r7h"),
)
base_d.write.mode("overwrite").parquet("/shm_work/tbl_d")
base_b.write.mode("overwrite").parquet("/shm_work/tbl_b")
spark.read.parquet("/shm_work/tbl_d").createOrReplaceTempView("tbl_d")
spark.read.parquet("/shm_work/tbl_b").createOrReplaceTempView("tbl_b")

SQL = (
    "SELECT cv, COUNT(*) AS cnt, SUM(a3) AS s_a3, SUM(yy) AS s_yy FROM ("
    "  SELECT coalesce(d.cvwqz6MyB1, b.cvwqz6MyB1) AS cv,"
    "         CAST(coalesce(d.A3nORKj, b.A3nORKj) AS bigint) AS a3,"
    "         CAST(coalesce(d.YYk8V71j, b.YYk8V71j) AS bigint) AS yy"
    "  FROM tbl_d d FULL OUTER JOIN tbl_b b"
    "    ON b.r7h = d.r7h AND b.RB9 = d.RB9 AND b.FJuZpmHF6Y = d.FJuZpmHF6Y"
    "  WHERE coalesce(d.cvwqz6MyB1, b.cvwqz6MyB1) = 105"
    "    AND coalesce(d.FJuZpmHF6Y, b.FJuZpmHF6Y) IN (1137159934)"
    "  UNION ALL "
    "  SELECT coalesce(d.cvwqz6MyB1, b.cvwqz6MyB1) AS cv,"
    "         CAST(coalesce(d.A3nORKj, b.A3nORKj) AS bigint) AS a3,"
    "         CAST(coalesce(d.YYk8V71j, b.YYk8V71j) AS bigint) AS yy"
    "  FROM tbl_d d FULL OUTER JOIN tbl_b b"
    "    ON b.r7h = d.r7h AND b.RB9 = d.RB9 AND b.FJuZpmHF6Y = d.FJuZpmHF6Y"
    "  WHERE coalesce(d.cvwqz6MyB1, b.cvwqz6MyB1) = 127"
    "    AND coalesce(d.FJuZpmHF6Y, b.FJuZpmHF6Y) IN (1137159934)"
    ") t GROUP BY cv ORDER BY cv"
)

# 8 warmup queries for OpenJDK 21 C2 JIT convergence
warm_times = []
expected = None
for _ in range(8):
    wt0 = time.monotonic()
    res_rows = [list(r) for r in spark.sql(SQL).collect()]
    warm_times.append(round(time.monotonic() - wt0, 3))
    if expected is None:
        expected = res_rows
    elif res_rows != expected:
        raise RuntimeError(f"Non-deterministic Spark result: {res_rows} != {expected}")

with open("/ctl/warmup.json", "w") as fp:
    json.dump({"warm_times": warm_times, "expected": expected}, fp)

sock_path = "/ctl/runner.sock"
if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
os.chmod(sock_path, 0o666)
srv.listen(4)
while True:
    conn, _ = srv.accept()
    try:
        cmd = conn.recv(64).decode().strip()
        if cmd == "QUIT":
            conn.sendall(b"BYE\n")
            break
        n_q = int(cmd.split()[1]) if len(cmd.split()) > 1 else 5
        t0 = time.monotonic()
        for _ in range(n_q):
            rr = [list(r) for r in spark.sql(SQL).collect()]
            if rr != expected:
                raise RuntimeError(f"Result mismatch: {rr}")
        wall_s = time.monotonic() - t0
        msg = json.dumps({"rc": 0, "units": n_q, "wall_s": round(wall_s, 4), "rows": expected}) + "\n"
        conn.sendall(msg.encode())
    finally:
        conn.close()
spark.stop()
"""


def run_spark_bench(arch, cpus, tmp):
    """Meta DCPerf #6: SparkBench (Apache Spark 4.1.2 / OpenJDK 21 in tmpfs, persistent zero-runc Unix socket daemon)."""
    svc_cpus = ",".join(map(str, cpus[:4]))
    ctrl_cpu = str(cpus[5])
    uid = uuid.uuid4().hex[:6]
    container = f"pair-blind-spark-{uid}"
    ctl_dir = Path(tmp) / f"ctl_spark_{uid}"
    ctl_dir.mkdir(parents=True, exist_ok=True)
    shm_dir = Path(f"/dev/shm/pair_blind_spark_{uid}")
    (shm_dir / "local").mkdir(parents=True, exist_ok=True)
    (shm_dir / "daemon.py").write_text(SPARK_DAEMON_PY)
    sock_host = ctl_dir / "runner.sock"

    trigger_script = ctl_dir / "trigger_spark.py"
    trigger_script.write_text(
        "import json, os, socket, sys\n"
        "os.chdir(os.path.dirname(sys.argv[1]))\n"
        "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "s.connect(os.path.basename(sys.argv[1]))\n"
        "s.sendall(('RUN ' + sys.argv[2] + '\\n').encode())\n"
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
            "docker", "run", "-d", "--rm", "--pull=never", "--network=none", "--hostname", "localhost",
            "--name", container, "--memory", "8g",
            "--cpuset-mems", "1", "--cpuset-cpus", svc_cpus,
            "-e", "SPARK_LOCAL_IP=127.0.0.1", "-e", "HOME=/shm_work",
            "-v", f"{shm_dir}:/shm_work", "-v", f"{ctl_dir}:/ctl",
            settings["spark_image"], "/opt/spark/bin/spark-submit", "/shm_work/daemon.py",
        ])
        created = True
        for _ in range(300):
            if sock_host.exists():
                break
            time.sleep(0.5)
        else:
            logs = run_cmd(["docker", "logs", container], check=False)
            raise RuntimeError(f"Spark daemon not ready: {logs.stdout[-400:]} {logs.stderr[-800:]}")

        warm_info = json.loads((ctl_dir / "warmup.json").read_text())
        cg = get_container_perf_cgroup(container)
        root_pid = run_cmd(["docker", "inspect", "--format", "{{.State.Pid}}", container]).stdout.strip()
        read_cpu, cpu_clock = container_cpu_reader(root_pid)
        units = 5
        base_trigger = ["taskset", "-c", ctrl_cpu, "python3", str(trigger_script), str(sock_host), str(units)]
        native_wall_samples = []

        # Minimal symfs for JVM native libraries (libjvm.so, libc)
        symfs = Path(tmp) / "spark_symfs"
        symfs.mkdir(exist_ok=True)
        for d in ["/opt/java/openjdk/lib", "/usr/lib/x86_64-linux-gnu"]:
            dest = symfs / d.lstrip("/")
            if not dest.exists():
                dest.parent.mkdir(parents=True, exist_ok=True)
                run_cmd(["docker", "cp", "-L", f"{container}:{d}", str(dest)], timeout=120)

        def one_cohort(mode):
            data_path = os.path.join(tmp, f"spark_{mode}_{uuid.uuid4().hex[:6]}.data")
            extra = {}
            ru0 = resource.getrusage(resource.RUSAGE_CHILDREN)
            cpu_begin = read_cpu()
            cpu_end = None
            try:
                if mode == "native":
                    res = run_cmd(base_trigger, timeout=180)
                elif mode == "tma":
                    ev1 = tma_event_list_pass1(arch)
                    cmd1 = stat_command(ctrl_cpu, ev1, cpus=svc_cpus, cgroup=cg) + base_trigger
                    res = run_cmd(cmd1, timeout=180)
                    cpu_end = read_cpu()
                    ru_p1 = resource.getrusage(resource.RUSAGE_CHILDREN)
                    record_stat(extra, res, ev1, "1", completed_units=units)
                    for pass_name, events in pass2_events():
                        cmd2 = stat_command(ctrl_cpu, events, cpus=svc_cpus, cgroup=cg) + base_trigger
                        pb = read_cpu()
                        res2 = run_cmd(cmd2, timeout=180)
                        pe = read_cpu()
                        info2 = json.loads(res2.stdout.strip().splitlines()[-1])
                        extra.setdefault("additional_pass_cohorts", []).append({
                            "pass": pass_name, "units": units,
                            "du_ms": round((pe[0] - pb[0]) / 1e6 / units, 3),
                            "dk_ms": round((pe[1] - pb[1]) / 1e6 / units, 3),
                            "wall_s": info2["wall_s"],
                        })
                        record_stat(extra, res2, events, pass_name, completed_units=units)
                elif mode == "pebs":
                    cmd = pebs_command(ctrl_cpu, cg, data_path) + base_trigger
                    res = run_cmd(cmd, timeout=240)
                    cpu_end = read_cpu()
                    extra["pebs"] = parse_pebs_by_role(data_path)
                elif mode == "pt":
                    wmed = statistics.median(native_wall_samples) if native_wall_samples else 4.0
                    d1 = max(0.25, 0.25 * wmed)
                    d2 = max(d1 + 0.4, 0.65 * wmed)
                    res, extra["pt_control"] = record_short_batch_pt(
                        run_cmd, ctrl_cpu, svc_cpus, cg, data_path, base_trigger, d1, d2
                    )
                    cpu_end = read_cpu()
                    extra["pt_simd"] = parse_short_pt_simd_license(data_path, symfs=str(symfs))
            finally:
                if os.path.exists(data_path):
                    run_cmd(["sudo", "-n", "rm", "-f", data_path], check=False)

            if cpu_end is None:
                cpu_end = read_cpu()
            ru_all = resource.getrusage(resource.RUSAGE_CHILDREN)
            host_child_cpu_ms = round(((ru_all.ru_utime - ru0.ru_utime) + (ru_all.ru_stime - ru0.ru_stime)) * 1000.0, 2)
            host_child_cpu_ms_p1 = round(((ru_p1.ru_utime - ru0.ru_utime) + (ru_p1.ru_stime - ru0.ru_stime)) * 1000.0, 2) if mode == "tma" else host_child_cpu_ms
            info = json.loads(res.stdout.strip().splitlines()[-1])
            if mode == "native":
                native_wall_samples.append(info["wall_s"])
            out = {
                "mode": mode, "units": units, "completed": units,
                "wall_s": round(info["wall_s"], 3),
                "du_ms": round((cpu_end[0] - cpu_begin[0]) / 1e6 / units, 3),
                "dk_ms": round((cpu_end[1] - cpu_begin[1]) / 1e6 / units, 3),
                "host_child_cpu_ms": host_child_cpu_ms,
                "host_child_cpu_ms_pass1": host_child_cpu_ms_p1,
                "cpu_clock": cpu_clock,
            }
            out.update(extra)
            return out

        cohorts = [
            one_cohort("native"),
            one_cohort("tma"),
            one_cohort("native"),
            one_cohort("pebs"),
            one_cohort("native"),
            one_cohort("pt"),
            one_cohort("native"),
        ]
        nat_dus = [c["du_ms"] for c in cohorts if c["mode"] == "native"]
        return {
            "native_du_ms_med": round(statistics.median(nat_dus), 3),
            "native_du_ms_list": nat_dus,
            "warmup_history": warm_info["warm_times"],
            "expected_rows": warm_info["expected"],
            "aba_overhead_pct": compute_aba_overhead(cohorts),
            "cohorts": cohorts,
        }
    finally:
        if created:
            run_cmd(["docker", "rm", "-f", container], check=False)
        run_cmd(["sudo", "-n", "rm", "-rf", str(shm_dir), str(ctl_dir)], check=False)


def main():
    arch = settings["arch"]
    work_root = Path(settings["work_root"])
    work_root.mkdir(parents=True, exist_ok=True)
    tmp = str(work_root / "tmp")
    os.makedirs(tmp, exist_ok=True)

    # Clean up any leftover smoke temp dirs on /dev/shm if present
    run_cmd(["sudo", "-n", "bash", "-c", "rm -rf /dev/shm/pair_spark_smoke_*"], check=False)

    cpus, idle_info = pick_idle_numa1_cpus(7)
    out = {
        "arch": arch,
        "run_id": settings["run_id"],
        "cpus": cpus,
        "idle_check": idle_info,
        "workloads": {},
    }
    only = settings.get("only_workloads") or ["tao_bench", "spark_bench"]
    for name in only:
        print(f"[{arch}] starting {name} ...", flush=True)
        t0 = time.monotonic()
        if name == "tao_bench":
            out["workloads"][name] = run_tao_bench(arch, cpus, tmp)
        elif name == "spark_bench":
            out["workloads"][name] = run_spark_bench(arch, cpus, tmp)
        print(f"[{arch}] finished {name} in {time.monotonic()-t0:.1f}s: Du={out['workloads'][name]['native_du_ms_med']} ms", flush=True)

    (work_root / "result.json").write_text(json.dumps(out, indent=2))
    print(f"[{arch}] SAVED {work_root / 'result.json'}", flush=True)


if __name__ == "__main__":
    main()
