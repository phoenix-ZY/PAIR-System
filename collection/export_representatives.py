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


def temporal_representatives(groups, candidates, count):
    """Retain code groups at separated capture times, without consulting CPI."""
    selected = []
    for group in groups:
        eligible = [r for r in candidates if r["cluster"] == group["cluster"]
                    and not r.get("startup",False) and r.get("label_eligible",True)]
        # Keep at most one window from a single burst, even when it contains thousands.
        by_burst = {}
        for row in eligible:
            previous = by_burst.get(row["burst"])
            if previous is None or row["distance_to_representative"] < previous["distance_to_representative"]:
                by_burst[row["burst"]] = row
        rows = sorted(by_burst.values(), key=lambda r:r["age_s"])
        if not rows:
            selected.append(group)
            continue
        chunks = np.array_split(np.arange(len(rows)), min(count,len(rows)))
        for chunk in chunks:
            center = (rows[chunk[0]]["age_s"]+rows[chunk[-1]]["age_s"])/2
            chosen = min((rows[i] for i in chunk),key=lambda r:(abs(r["age_s"]-center),r["distance_to_representative"]))
            selected.append(dict(group,representative=chosen))
    return selected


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
    p.add_argument("--per-group", type=int, default=1)
    a = p.parse_args()
    if a.per_group < 1:
        p.error("--per-group must be positive")
    root = a.run.resolve()
    output = root / a.selected_name
    output.mkdir(exist_ok=False)
    groups = read_json(root / a.analysis_name / "representatives.json")
    if a.per_group > 1:
        candidates = [json.loads(line) for line in (root / a.analysis_name / "candidates.jsonl").read_text().splitlines()]
        groups = temporal_representatives(groups,candidates,a.per_group)
    write_json(output / "selection.json", groups)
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
                        ids=np.asarray(ids), cluster=np.asarray([g["cluster"] for g in groups]),
                        sample_ids=np.asarray([sha(root/"run.json")+"/"+value for value in ids]),
                        training_eligible=np.asarray([g.get("training_eligible",True) for g in groups]),
                        startup=np.asarray([g["representative"].get("startup",False) for g in groups]))
    spec_file=root.parent/"spec-run.json"
    spec=read_json(spec_file) if spec_file.exists() else {}
    case=spec.get("case",{})
    lineage=dict(program=spec.get("program"),family=spec.get("family"),size=case.get("size"),
                 input_instance=case.get("instance"),binary_sha256=case.get("binary_sha256"),
                 catalog_sha256=spec.get("catalog_sha256"),source_run_sha256=sha(root/"run.json"))
    with (output/"samples.jsonl").open("w") as target:
        for group in groups:
            row=group["representative"]
            sample=dict(lineage,sample_id=lineage["source_run_sha256"]+"/"+row["id"],
                        prefix=row["id"],cluster=group["cluster"],burst=row["burst"],
                        instructions=row["instructions"],cycles=row["cycles"],
                        age_lower_s=row.get("age_lower_s",row["age_s"]),
                        age_upper_s=row.get("age_upper_s",row["age_s"]),
                        startup=row.get("startup",False),training_eligible=group.get("training_eligible",True))
            target.write(json.dumps(sample)+"\n")
    write_json(output / "manifest.json", dict(windows=len(ids), blocks=len(counts), per_group=a.per_group,
               selection_policy="code prototype" if a.per_group==1 else "time strata within code group, distinct bursts, no CPI selection",
               source_run_sha256=sha(root / "run.json"), representatives_sha256=sha(root / a.analysis_name / "representatives.json"),
               files={f.name: sha(f) for f in sorted(output.iterdir()) if f.is_file()},
               plugin_sha256=sha(a.plugin), source_sha256=sha(__file__)))
    print(json.dumps(dict(selected=len(ids), blocks=len(counts))), flush=True)


if __name__ == "__main__":
    main()

