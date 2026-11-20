"""Materialize automatically selected instruction streams and verify their PT labels."""
import argparse
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
import json
from pathlib import Path
import subprocess

import numpy as np

from discover_phases import read_json
from free_running import write_json
from resident_capture_v3 import sha


def export_burst(task):
    directory, spans, plugin, cpu = task
    trace = directory / read_json(directory / "quality.json")["decode_file"]
    args = ["taskset", "-c", str(cpu), "perf", "script", "--ns",
            "-i", str(trace), "--itrace=i1ibxe",
            "--dlfilter", str(plugin), "--dlarg", str(spans), "-F", "tid,time,ip,ipc"]
    with spans.with_suffix(".stderr").open("w") as stderr:
        subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=stderr, timeout=600)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--run", type=Path, required=True)
    p.add_argument("--plugin", type=Path, required=True)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--decode-cpu", type=int, default=32)
    p.add_argument("--analysis-name", default="analysis")
    p.add_argument("--selected-name", default="selected")
    a = p.parse_args()
    root = a.run.resolve()
    output = root / a.selected_name
    output.mkdir(exist_ok=False)
    groups = read_json(root / a.analysis_name / "representatives.json")
    by_burst = defaultdict(list)
    for group in groups:
        row = group["representative"]
        prefix = output / row["id"]
        by_burst[row["burst"]].append((row["start"], row["end"], prefix))
    tasks = []
    for index, (burst, ranges) in enumerate(by_burst.items()):
        spans = output / (burst + ".ranges.tsv")
        spans.write_text("".join(f"{start}\t{end}\t{prefix}\n" for start, end, prefix in sorted(ranges)))
        tasks.append((root / burst, spans, a.plugin.resolve(), a.decode_cpu + index % a.workers))
    with ProcessPoolExecutor(max_workers=a.workers) as pool:
        list(pool.map(export_burst, tasks))
    counts, cycles, starts, ids = [], [], [], []
    for group in groups:
        row = group["representative"]
        prefix = output / row["id"]
        ips = np.memmap(str(prefix) + ".ips.bin", dtype="<u8", mode="r")
        codes = {}
        for line in Path(str(prefix) + ".codes.tsv").read_text().splitlines():
            address, encoded = line.split("\t")
            if not encoded or len(encoded) % 2 or len(encoded) > 30:
                raise ValueError("Missing or invalid instruction bytes")
            codes[int(address)] = bytes.fromhex(encoded)
        assert set(np.unique(ips)).issubset(codes)
        bins = np.genfromtxt(str(prefix) + ".bins.csv", delimiter=",", names=True, dtype=np.uint64)
        bins = np.atleast_1d(bins)
        edges = np.asarray(row["edges"]) - row["start"]
        assert len(ips) == row["instructions"] == edges[-1]
        assert np.array_equal(bins["end"] - bins["instructions"], bins["previous_end"])
        assert np.array_equal(bins["previous_end"], np.r_[0, bins["end"][:-1]])
        ends = np.r_[0, bins["end"]]
        cumulative = np.r_[0, bins["cycles"].cumsum()]
        positions = np.searchsorted(ends, edges)
        assert np.array_equal(ends[positions], edges)
        assert np.array_equal(np.diff(cumulative[positions]), row["block_cycles"])
        counts.extend(np.diff(edges))
        cycles.extend(row["block_cycles"])
        starts.extend(edges[:-1])
        ids.append(row["id"])
    np.savez_compressed(output / "labels.npz", n=np.asarray(counts), c=np.asarray(cycles),
                        block_start=np.asarray(starts), owner=np.repeat(np.arange(len(ids)), 32),
                        ids=np.asarray(ids), cluster=np.asarray([g["cluster"] for g in groups]))
    write_json(output / "manifest.json", dict(windows=len(ids), blocks=len(counts),
               source_run_sha256=sha(root / "run.json"), representatives_sha256=sha(root / a.analysis_name / "representatives.json"),
               files={f.name: sha(f) for f in sorted(output.iterdir()) if f.is_file()},
               plugin_sha256=sha(a.plugin), source_sha256=sha(__file__)))
    print(json.dumps(dict(selected=len(ids), blocks=len(counts))), flush=True)


if __name__ == "__main__":
    main()

