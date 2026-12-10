"""Standalone local runner for probes_5axis_v2.c on ANY Linux x86-64 host (Intel EMR/GNR/SPR/ICX/SKX or AMD Zen4/5).

Usage on a new target host:
  python3 tiered_transport/probes/run_probe_local.py --arch EMR --out EMR.json
  python3 tiered_transport/probes/run_probe_local.py --arch AMD_GENOA --numa 0 --out AMD_GENOA.json

Outputs the exact probes_5axis_v2 JSON schema consumed by `model/predict_new_host.py` and `model/evaluate_tiered_paper.py`.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time


HERE = Path(__file__).resolve().parent


def run_cmd(args, timeout=240, check=True):
    res = subprocess.run(args, text=True, capture_output=True, timeout=timeout)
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


def pick_idle_cpus(count=4, numa_pref="auto", max_busy=0.05):
    iso_path = Path("/sys/devices/system/cpu/isolated")
    isolated = cpu_set(iso_path.read_text()) if iso_path.exists() else set()
    by_node = {}
    for line in run_cmd(["lscpu", "-p=CPU,CORE,SOCKET,NODE"]).stdout.splitlines():
        if not line.startswith("#"):
            parts = line.split(",")
            cpu, core, sock = int(parts[0]), int(parts[1]), int(parts[2])
            node = int(parts[3]) if len(parts) > 3 and parts[3].strip().isdigit() else 0
            by_node.setdefault(node, {}).setdefault((sock, core), []).append(cpu)

    t0 = cpu_times()
    time.sleep(1.5)
    t1 = cpu_times()

    def busy(c):
        d = [b - a for a, b in zip(t0[c], t1[c])]
        return 1.0 - (d[3] + d[4]) / max(sum(d), 1)

    allowed = os.sched_getaffinity(0)
    node_order = [int(numa_pref)] if numa_pref != "auto" else ([1, 0] + sorted(n for n in by_node if n not in (0, 1)))
    for node in node_order:
        if node not in by_node:
            continue
        cands = sorted(
            (max(busy(c) for c in grp), min(set(grp) & allowed))
            for grp in by_node[node].values()
            if not isolated.intersection(grp) and (set(grp) & allowed)
        )
        if len(cands) >= count and cands[count - 1][0] < max_busy:
            return node, [c for _, c in cands[:count]], cands[:count]
    raise RuntimeError(f"Insufficient idle physical cores (need {count}, max_busy<{max_busy}) on nodes {node_order}")


def parse_perf_freq(stderr_text):
    cyc, ins, tclk = 0.0, 0.0, 0.0
    l0, l1, l2 = 0.0, 0.0, 0.0
    for ln in stderr_text.splitlines():
        ps = ln.split("|")
        if len(ps) < 3:
            continue
        try:
            v = float(ps[0].strip())
        except ValueError:
            continue
        ev = ps[2].strip()
        if ev == "cycles:u":
            cyc = v
        elif ev == "instructions:u":
            ins = v
        elif ev == "task-clock":
            tclk = v
        elif ev == "r0728:u":
            l0 = v
        elif ev == "r1828:u":
            l1 = v
        elif ev == "r2028:u":
            l2 = v
    lsum = l0 + l1 + l2
    lic = [round(l0 / lsum, 4), round(l1 / lsum, 4), round(l2 / lsum, 4)] if lsum > 0 else [1.0, 0.0, 0.0]
    return {
        "cycles": cyc,
        "instructions": ins,
        "task_clock_ms": tclk,
        "eff_freq_ghz": (cyc / (tclk * 1e6)) if tclk > 0 else 0.0,
        "lic": lic,
    }


def read_sysfs_caches(cpu):
    caches = []
    base = Path(f"/sys/devices/system/cpu/cpu{cpu}/cache")
    if base.exists():
        for idx_dir in sorted(base.glob("index*")):
            try:
                caches.append({
                    "level": int((idx_dir / "level").read_text().strip()),
                    "type": (idx_dir / "type").read_text().strip(),
                    "size": (idx_dir / "size").read_text().strip(),
                })
            except OSError:
                pass
    return caches


def detect_cpu_vendor():
    txt = Path("/proc/cpuinfo").read_text(errors="ignore")
    for ln in txt.splitlines():
        if ln.startswith("vendor_id"):
            return ln.split(":", 1)[1].strip()
    return "unknown"


def detect_perf_prefix(use_sudo):
    if not shutil.which("perf"):
        return None
    base = (["sudo", "-n"] if use_sudo else []) + ["env", "LC_ALL=C", "perf"]
    r = run_cmd(base + ["stat", "-e", "cycles:u,instructions:u,task-clock", "--", "true"], check=False)
    if r.returncode == 0:
        return base
    if use_sudo:
        # Try without sudo if perf_event_paranoid allows user-mode perf
        base2 = ["env", "LC_ALL=C", "perf"]
        r2 = run_cmd(base2 + ["stat", "-e", "cycles:u,instructions:u,task-clock", "--", "true"], check=False)
        if r2.returncode == 0:
            return base2
    return None


def main():
    ap = argparse.ArgumentParser(description="Run 20s 5-axis hardware probe locally on any x86-64 Linux host.")
    ap.add_argument("--arch", required=True, help="Target architecture tag, e.g., EMR, GNR, AMD_GENOA")
    ap.add_argument("--out", required=True, help="Output JSON path")
    ap.add_argument("--numa", default="auto", help="Preferred NUMA node ('auto', '0', '1', ...)")
    ap.add_argument("--max-busy", type=float, default=0.05, help="Max allowed background busy fraction per core")
    ap.add_argument("--no-sudo", action="store_true", help="Do not prefix perf with sudo -n")
    ap.add_argument("--skip-joint-roi", action="store_true", help="Skip Intel-specific joint FIFO-ROI PMU calibration")
    args = ap.parse_args()

    vendor = detect_cpu_vendor()
    is_intel = "GenuineIntel" in vendor
    node, cpus, busy_info = pick_idle_cpus(4, numa_pref=args.numa, max_busy=args.max_busy)
    cargs = [str(c) for c in cpus]
    has_numactl = shutil.which("numactl") is not None
    perf_prefix = detect_perf_prefix(use_sudo=not args.no_sudo)
    t_start = time.monotonic()

    out = {
        "arch": args.arch,
        "vendor": vendor,
        "numa_node": node,
        "cpus": cpus,
        "busy_info": busy_info,
        "sysfs_caches": read_sysfs_caches(cpus[0]),
        "perf_available": perf_prefix is not None,
    }

    probe_c = (HERE / "probes_5axis_v2.c").read_text(encoding="utf-8")
    with tempfile.TemporaryDirectory(prefix="pair_5axis_v2_") as tmp:
        src = os.path.join(tmp, "probes_5axis_v2.c")
        exe = os.path.join(tmp, "probes_5axis_v2")
        Path(src).write_text(probe_c, encoding="utf-8")
        run_cmd(["gcc", "-O2", "-march=x86-64", "-pthread", "-o", exe, src])
        out["probe_sha256"] = run_cmd(["sha256sum", exe]).stdout.split()[0]

        def wrap_numa(cmd):
            return (["numactl", f"--membind={node}"] + cmd) if has_numactl else cmd

        def run_mode(mode, with_perf=False):
            cmd = wrap_numa([exe, mode] + cargs)
            if with_perf and perf_prefix:
                evs = "cycles:u,instructions:u,task-clock,r0728:u,r1828:u,r2028:u" if is_intel else "cycles:u,instructions:u,task-clock"
                cmd = perf_prefix + ["stat", "--no-big-num", "-x", "|", "-e", evs, "--"] + cmd
            res = run_cmd(cmd, timeout=240)
            return res.stdout, (parse_perf_freq(res.stderr) if (with_perf and perf_prefix) else None)

        # Axis 1: Disjoint memory cliff (k=1, 2, 4, 8; 16 KiB -> 256 MiB true DRAM)
        s_mem, _ = run_mode("mem", False)
        mlp1, mlp2, mlp4, mlp8 = {}, {}, {}, {}
        for ln in s_mem.splitlines():
            ps = ln.split(",")
            if len(ps) == 4:
                if ps[0] == "mem_mlp1": mlp1.setdefault(ps[1], []).append(float(ps[3]))
                elif ps[0] == "mem_mlp2": mlp2.setdefault(ps[1], []).append(float(ps[3]))
                elif ps[0] == "mem_mlp4": mlp4.setdefault(ps[1], []).append(float(ps[3]))
                elif ps[0] == "mem_mlp8": mlp8.setdefault(ps[1], []).append(float(ps[3]))
        out["mem_mlp1_ns"] = {k: statistics.median(v) for k, v in mlp1.items()}
        out["mem_mlp2_ns"] = {k: statistics.median(v) for k, v in mlp2.items()}
        out["mem_mlp4_ns"] = {k: statistics.median(v) for k, v in mlp4.items()}
        out["mem_mlp8_ns"] = {k: statistics.median(v) for k, v in mlp8.items()}

        # Joint FIFO-ROI PMU MLP_eff calibration (Intel PMU; graceful fallback on AMD/VM)
        if perf_prefix and is_intel and not args.skip_joint_roi:
            joint_evs = "cycles:u,instructions:u,l1d_pend_miss.pending:u,l1d_pend_miss.pending_cycles:u,mem_load_retired.l3_hit:u,mem_load_retired.l3_miss:u"
            joint = {}
            ok_joint = True
            for k in (1, 2, 4, 8):
                joint[str(k)] = {}
                for kib in (256, 8192, 65536, 262144):
                    steps = 20000000 if kib <= 256 else (8000000 if kib <= 8192 else 3200000)
                    ctl = os.path.join(tmp, f"ctl_{k}_{kib}")
                    ack = os.path.join(tmp, f"ack_{k}_{kib}")
                    os.mkfifo(ctl); os.mkfifo(ack)
                    try:
                        cmd = (
                            perf_prefix
                            + ["stat", "--no-big-num", "-x", "|", "-D", "-1", "--control", f"fifo:{ctl},{ack}", "-e", joint_evs, "--"]
                            + wrap_numa([exe, "mem_joint", str(cpus[0]), str(k), str(kib), str(steps), ctl, ack])
                        )
                        res = run_cmd(cmd, timeout=180, check=False)
                        if res.returncode != 0:
                            ok_joint = False
                            out["joint_roi_note"] = f"Skipped due to PMU availability: {res.stderr[-300:]}"
                            break
                        recs = {}
                        for ln in res.stderr.splitlines():
                            parts = ln.split("|")
                            if len(parts) >= 5:
                                try:
                                    recs[parts[2].strip()] = (float(parts[0].strip()), float(parts[4].strip()))
                                except ValueError:
                                    pass
                        out_j = json.loads(res.stdout.strip())
                        pend = recs.get("l1d_pend_miss.pending:u", (0.0, 0.0))[0]
                        pcyc = recs.get("l1d_pend_miss.pending_cycles:u", (0.0, 0.0))[0]
                        cyc = recs.get("cycles:u", (0.0, 0.0))[0]
                        l3h = recs.get("mem_load_retired.l3_hit:u", (0.0, 0.0))[0]
                        l3m = recs.get("mem_load_retired.l3_miss:u", (0.0, 0.0))[0]
                        joint[str(k)][str(kib)] = {
                            "ns_per_load": out_j["ns_per_load"],
                            "cyc_per_load": round(cyc / out_j["steps"], 3),
                            "mlp_pmu": round(pend / pcyc, 4) if pcyc > 0 else float(k),
                            "l3_miss_share_of_l3": round(l3m / max(1.0, l3h + l3m), 4),
                            "min_run_pct": min(v[1] for v in recs.values()) if recs else 0.0,
                        }
                    finally:
                        for fp in (ctl, ack):
                            if os.path.exists(fp):
                                os.unlink(fp)
                if not ok_joint:
                    break
            if ok_joint:
                out["mem_joint_roi"] = joint

        s_bw, bw_pf = run_mode("bw4", True)
        for ln in s_bw.splitlines():
            ps = ln.split(",")
            if len(ps) >= 4 and ps[0] == "bw4_stream":
                out["bw4_gbps"] = float(ps[3])
        out["bw4_perf"] = bw_pf

        # Axis 2: Frontend I-cache / BTB & non-aliased 4 KiB sequential width
        s_fe, fe_pf = run_mode("fe", True)
        fe_map = {}
        for ln in s_fe.splitlines():
            ps = ln.split(",")
            if len(ps) == 4 and ps[0] == "fe_code":
                fe_map.setdefault(ps[1], []).append(float(ps[3]))
        out["fe_code_ns"] = {k: statistics.median(v) for k, v in fe_map.items()}
        out["fe_perf"] = fe_pf

        s_fes, fes_pf = run_mode("fe_seq", True)
        fes_map = {}
        for ln in s_fes.splitlines():
            ps = ln.split(",")
            if len(ps) == 4 and ps[0] == "fe_seq":
                fes_map.setdefault(ps[1], []).append(float(ps[3]))
        out["fe_seq_ns"] = {k: statistics.median(v) for k, v in fes_map.items()}
        out["fe_seq_perf"] = fes_pf

        # Axis 3: Branch misprediction penalty
        s_br, _ = run_mode("br", False)
        br_map = {}
        for ln in s_br.splitlines():
            ps = ln.split(",")
            if len(ps) == 4:
                br_map.setdefault(ps[0], []).append(float(ps[3]))
        out["branch_ns"] = {k: statistics.median(v) for k, v in br_map.items()}

        # Axis 4: Core scalar/FP/AVX2/AVX-512 effective frequencies
        core_res, freq_res = {}, {}
        for m in ("core_int_1c", "core_int_4c", "core_width_4c", "core_avx2_4c", "core_avx512_4c", "freq_duty25"):
            s_c, pf_c = run_mode(m, True)
            freq_res[m] = pf_c
            tmp_m = {}
            for ln in s_c.splitlines():
                ps = ln.split(",")
                if len(ps) == 4:
                    tmp_m.setdefault(f"{ps[0]}_{ps[1]}c", []).append(float(ps[3]))
            for k, v in tmp_m.items():
                core_res[k] = statistics.median(v)
        out["core_ns"] = core_res
        out["core_freq"] = freq_res

        # Axis 5: 4-core atomic coherence / lock handoff
        s_sy, _ = run_mode("sync4", False)
        sy_vals = [float(ln.split(",")[3]) for ln in s_sy.splitlines() if ln.startswith("sync_pingpong4,")]
        out["sync4_handoff_ns"] = statistics.median(sy_vals) if sy_vals else None

    out["probe_version"] = "v2_disjoint_mlp1248_truedram256m"
    out["total_probe_wall_s"] = round(time.monotonic() - t_start, 2)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"SAVED_PROBE: {out_path} ({out['total_probe_wall_s']}s, node={node}, cpus={cpus})")


if __name__ == "__main__":
    main()
