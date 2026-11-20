"""Decode entire PT bursts and cluster cycle-aligned windows by executed code."""
import argparse
from concurrent.futures import ProcessPoolExecutor
import json
from pathlib import Path
import subprocess

import numpy as np
from scipy.sparse import csr_matrix, save_npz

from audit_auxtrace_index import audit
from free_running import pmu_bounds, write_json
from resident_capture_v3 import sha
from reindex_aux import reindex


def read_json(path):
    return json.loads(path.read_text())


def prepare_trace(directory):
    raw = directory / "trace.data"
    physical = audit(raw)
    write_json(directory / "aux-audit.json", physical)
    trace = raw
    if not physical["index_exactly_matches_physical_auxtrace_order"]:
        if not physical["physical_scan_complete"]:
            raise ValueError("Malformed physical AUX records")
        trace = directory / "trace.reindexed.data"
        evidence = directory / "reindex.json"
        if not evidence.exists():
            write_json(evidence, reindex(raw, trace))
        repair = read_json(evidence)
        if repair["source_sha256_before"] != physical["file_sha256"] or sha(trace) != repair["derived_sha256"]:
            raise ValueError("Indexed derivative provenance mismatch")
        repaired = audit(trace)
        if (not repaired["index_exactly_matches_physical_auxtrace_order"]
            or repaired["raw_body_sha256"] != physical["raw_body_sha256"]):
            raise ValueError("Indexed derivative body mismatch")
    if (physical["record_type_counts"].get(2, 0) or physical["record_type_counts"].get(13, 0)
        or any(flag & (1 | 2 | 8) for flag in physical["aux_flags"])):
        raise ValueError("Lost samples, truncated/overwritten/colliding AUX data")
    events = subprocess.check_output(["perf", "evlist", "-i", str(raw)], text=True).splitlines()
    if set(events) != {"intel_pt/cyc=1/u", "dummy:u"}:
        raise ValueError(f"Unexpected events: {events}")
    return trace, physical, events


def decode_burst(task):
    directory, plugin, cpu = task
    result = dict(directory=directory.name)
    try:
        trace, physical, events = prepare_trace(directory)
        result["decode_file"] = trace.name
        prefix = directory / "stream"
        summary = prefix.with_suffix(".summary.json")
        if not summary.exists():
            if prefix.with_suffix(".windows.jsonl").exists():
                raise ValueError("Incomplete prior decode; retain it and use a new output prefix")
            args = ["taskset", "-c", str(cpu), "perf", "script", "--ns", "-i", str(trace),
                    "--itrace=i1ibxe", "--dlfilter", str(plugin), "--dlarg", str(prefix),
                    "-F", "tid,time,ip,ipc"]
            with (directory / "decode.stderr").open("w") as stderr:
                subprocess.run(args, stdout=subprocess.DEVNULL, stderr=stderr, check=True, timeout=600)
        counts = read_json(summary)
        burst = read_json(directory / "burst.json")
        bounds = pmu_bounds(burst)
        result.update(counts=counts, bounds=bounds, trace_sha256=physical["file_sha256"],
                      age_s=burst["age_s"], events=events)
        if counts["errors"] or counts["tid"] != burst["B"]["records"][0]["tid"]:
            raise ValueError("PT decode errors or unexpected thread")
        if bounds["running_fraction"] < .999:
            raise ValueError("PMU multiplexing")
        outside = {}
        for name, field in [("instructions", "accounted_instructions"), ("cycles", "cycles")]:
            value = counts[field]
            low, high = bounds["lower"][name], bounds["upper"][name]
            if min(value, high) <= 0:
                raise ValueError("Empty counters")
            outside[name] = max(low - value, value - high, 0) / max(1, (low + high) / 2)
        result["outside_bounds_fraction"] = outside
        if max(outside.values()) > .02:
            raise ValueError("PT count outside PMU bounds by more than 2%")
        result["status"] = "accepted"
    except Exception as error:
        result.update(status="rejected", error=repr(error))
    write_json(directory / "quality.json", result)
    return result


def mappings(path):
    result = []
    for line in path.read_text().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) != 6 or "x" not in fields[1]:
            continue
        low, high = (int(v, 16) for v in fields[0].split("-"))
        result.append((low, high, int(fields[2], 16), fields[5]))
    return result


def normalized_signature(window, maps, executable):
    signature = {}
    main = unknown = 0
    for address, count in window["code64"]:
        match = next((m for m in maps if m[0] <= address < m[1]), None)
        if match is None:
            unknown += count
            continue
        low, high, offset, binary = match
        key = f"{binary}@{address - low + offset:x}"
        signature[key] = signature.get(key, 0) + count
        main += count if binary == executable else 0
    return signature, main / window["instructions"], unknown / window["instructions"]


def cluster_codes(matrix, threshold):
    """Deterministic first-member prototypes, using only normalized code frequencies."""
    representatives = []
    assignments = []
    distances = []
    sparse_prototypes = []
    max_capacity = (256 * 1024**2) // max(1, matrix.shape[1] * 8)
    capacity = min(16, max_capacity)
    dense = np.zeros((capacity, matrix.shape[1])) if capacity else None
    vector = np.zeros(matrix.shape[1]) if capacity else None
    for index in range(matrix.shape[0]):
        row = matrix.getrow(index)
        if representatives:
            if dense is None:
                shortlist = range(len(representatives))
            else:
                row.sum_duplicates()
                vector.fill(0)
                vector[row.indices] = row.data
                approximate = np.abs(dense[:len(representatives)] - vector).sum(axis=1) / 2
                shortlist = np.flatnonzero(approximate <= approximate.min() + 1e-12)
            # Refine the winner and all numerical ties with the original sparse
            # operation, preserving distances, threshold decisions and tie order.
            exact = [(int(k), float(abs(row - sparse_prototypes[k]).sum()) / 2) for k in shortlist]
            nearest, distance = min(exact, key=lambda pair:pair[1])
        else:
            nearest, distance = -1, 0.
        if nearest == -1 or distance > threshold:
            if dense is not None:
                if len(representatives) == capacity:
                    larger = min(capacity * 2, max_capacity)
                    if larger == capacity:
                        dense = vector = None
                    else:
                        expanded = np.zeros((larger, matrix.shape[1]))
                        expanded[:capacity] = dense
                        dense, capacity = expanded, larger
                if dense is not None:
                    row.sum_duplicates()
                    dense[len(representatives), row.indices] = row.data
            representatives.append(index)
            sparse_prototypes.append(row)
            nearest = len(representatives) - 1
            distance = 0.
        assignments.append(nearest)
        distances.append(distance)
    return representatives, assignments, distances


def capture_age_bounds(burst, run):
    """Use the controller's common clock; perf's decoded clock can differ."""
    if run.get("launch_clock_ns"):
        launch=run["launch_clock_ns"]
        low=(burst["A"]["call_before_ns"]-launch)/1e9
        high=(burst["D"]["call_after_ns"]-launch)/1e9
        if low < 0 or high < low or high > run["runtime_s"]+.01:
            raise ValueError("Invalid monotonic capture-time bracket")
        return low,high
    return burst["age_s"],burst["age_s"]


def analyze(args):
    root = args.run.resolve()
    output = root / args.analysis_name
    output.mkdir(exist_ok=False)
    run = read_json(root / "run.json")
    jobs = [(root / r["directory"], args.plugin.resolve(), args.decode_cpu + i % args.workers)
            for i, r in enumerate(run["bursts"]) if r["status"] == "recorded"]
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        qualities = list(pool.map(decode_burst, jobs))
    write_json(output / "bursts.json", qualities)
    vocabulary = {}
    data, indices, indptr = [], [], [0]
    candidates = []
    excluded = 0
    for quality in qualities:
        if quality["status"] != "accepted":
            continue
        directory = root / quality["directory"]
        maps = mappings(directory / "maps.txt")
        age_low,age_high=capture_age_bounds(read_json(directory/"burst.json"),run)
        with (directory / "stream.windows.jsonl").open() as source:
            for ordinal, line in enumerate(source):
                window = json.loads(line)
                edges = np.asarray(window["edges"])
                cycles = np.asarray(window["block_cycles"])
                if (len(edges) != 33 or np.any(np.diff(edges) < 4096) or np.any(cycles <= 0)
                    or cycles.sum() != window["cycles"] or sum(n for a, n in window["code64"]) != window["instructions"]
                    or edges[-1] - edges[0] != window["instructions"]):
                    raise ValueError("Invalid streamed window accounting")
                signature, main, unknown = normalized_signature(window, maps, run["command"][0])
                if unknown > .01 or not signature:
                    excluded += 1
                    continue
                total = sum(signature.values())
                for key, count in sorted(signature.items()):
                    column = vocabulary.setdefault(key, len(vocabulary))
                    indices.append(column)
                    data.append(count / total)
                indptr.append(len(data))
                window.pop("code64")
                window.update(id=f"{directory.name}-window-{ordinal:05d}",
                              burst=directory.name, age_s=(age_low+age_high)/2,
                              age_lower_s=age_low, age_upper_s=age_high,
                              age_method="monotonic capture bracket; PT timestamps retained in their own clock",
                              startup=age_low < run.get("warmup_seconds", 0),
                              startup_boundary=age_low < run.get("warmup_seconds",0) < age_high,
                              pmu_width=max(quality["bounds"]["relative_width"].values()),
                              label_eligible=max(quality["bounds"]["relative_width"].values()) <= run.get("pmu_width_limit", float("inf")),
                              target_fraction=main, unresolved_fraction=unknown,
                              trace_sha256=quality["trace_sha256"])
                candidates.append(window)
    if not candidates:
        raise ValueError("No qualified PT windows")
    matrix = csr_matrix((data, indices, indptr), shape=(len(candidates), len(vocabulary)))
    save_npz(output / "code64.npz", matrix)
    write_json(output / "code64-columns.json", list(vocabulary))
    representatives, assignment, distances = cluster_codes(matrix, args.threshold)
    for index, row in enumerate(candidates):
        row.update(cluster=assignment[index], distance_to_representative=distances[index])
    with (output / "candidates.jsonl").open("w") as target:
        for row in candidates:
            target.write(json.dumps(row) + "\n")
    groups = []
    for cluster, representative in enumerate(representatives):
        rows = [r for r in candidates if r["cluster"] == cluster]
        eligible = [r for r in rows if not r["startup"] and r["label_eligible"]]
        chosen = min(eligible, key=lambda r:r["distance_to_representative"]) if eligible else candidates[representative]
        cpi = np.array([r["cycles"] / r["instructions"] for r in rows])
        groups.append(dict(cluster=cluster, representative=chosen, prototype_id=candidates[representative]["id"], training_eligible=bool(eligible),
                           startup_windows=sum(r["startup"] for r in rows), eligible_windows=len(eligible),
                           windows=len(rows), bursts=len({r["burst"] for r in rows}),
                           first_age_s=min(r["age_s"] for r in rows),
                           last_age_s=max(r["age_s"] for r in rows),
                           cpi_p10_p50_p90=np.quantile(cpi, [.1, .5, .9]).tolist()))
    write_json(output / "representatives.json", groups)
    report = dict(bursts=len(qualities), accepted_bursts=sum(r["status"] == "accepted" for r in qualities),
                  windows=len(candidates), blocks=32 * len(candidates), groups=len(groups),
                  excluded_unmapped_windows=excluded, threshold=args.threshold,
                  representative_policy="first-member prototypes; closest eligible post-startup member for export; TV of normalized code64",
                  label_use="cycles read only for quality checks and post-cluster reporting",
                  samples_are_independent=False, run_sha256=sha(root / "run.json"),
                  age_method="monotonic capture bracket; conservatively exclude startup-crossing gates",
                  plugin_sha256=sha(args.plugin), source_sha256=sha(__file__))
    write_json(output / "summary.json", report)
    print(json.dumps(report), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--plugin", type=Path, required=True)
    parser.add_argument("--threshold", type=float, default=.30)
    parser.add_argument("--analysis-name", default="analysis")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--decode-cpu", type=int, default=32)
    args = parser.parse_args()
    if not 0 < args.threshold < 1 or args.workers < 1:
        parser.error("Require threshold in (0,1) and positive workers")
    analyze(args)


if __name__ == "__main__":
    main()

