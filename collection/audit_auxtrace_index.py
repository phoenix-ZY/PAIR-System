#!/usr/bin/env python3
"""Read-only audit of perf single-file AUXTRACE index versus physical body.

stdlib only; original perf.data files are opened rb, never rewritten.
Example: python3 audit_auxtrace_index.py --header-audit perf_header_audit_v1.json
Output is JSON on stdout, or exclusive-created --output PATH.
"""
import argparse
import collections
import hashlib
import json
import struct
from pathlib import Path

AUXTRACE = 71
AUXTRACE_FEATURE = 18


def read_at(f, offset, size):
    f.seek(offset)
    data = f.read(size)
    if len(data) != size:
        raise ValueError(f"short read at {offset}: expected {size}, got {len(data)}")
    return data


def hash_region(f, offset, size):
    f.seek(offset)
    h = hashlib.sha256()
    while size:
        block = f.read(min(size, 1024 * 1024))
        if not block:
            raise ValueError("short hash read")
        h.update(block)
        size -= len(block)
    return h.hexdigest()


def audit(path, tag=None):
    path = Path(path)
    result = {"tag": tag, "path": str(path), "file_bytes": path.stat().st_size}
    with path.open("rb") as f:
        h = read_at(f, 0, 104)
        if h[:8] == b"PERFILE2":
            endian = "<"
        elif h[:8] == b"2ELIFREP":
            endian = ">"
        else:
            raise ValueError(f"unsupported perf magic {h[:8]!r}")
        q = struct.unpack(endian + "13Q", h)
        data_offset, data_size = q[5:7]
        data_end = data_offset + data_size
        if data_end > result["file_bytes"]:
            raise ValueError("data section exceeds file")
        feature_words = q[9:13]
        bits = [i for i in range(256) if feature_words[i // 64] & (1 << (i % 64))]
        features = {}
        for ordinal, bit in enumerate(bits):
            off, size = struct.unpack(endian + "QQ", read_at(f, data_end + 16 * ordinal, 16))
            features[bit] = {"offset": off, "size": size,
                             "descriptor_offset": data_end + 16 * ordinal}
        result.update(endian=endian, header_size=q[1], data_offset=data_offset,
                      data_size=data_size, data_end=data_end,
                      raw_body_sha256=hash_region(f, data_offset, data_size),
                      file_sha256=hash_region(f, 0, result["file_bytes"]),
                      features=features)
        physical = []
        aux_flags = []
        record_headers = {}
        counts = collections.Counter()
        errors = []
        pos = data_offset
        while pos < data_end:
            if pos + 8 > data_end:
                errors.append({"offset": pos, "error": "trailing bytes smaller than record header"})
                break
            event_type, misc, size = struct.unpack(endian + "IHH", read_at(f, pos, 8))
            if size < 8 or pos + size > data_end:
                errors.append({"offset": pos, "error": "invalid record header size", "type": event_type, "size": size})
                break
            record_headers[pos] = {"type": event_type, "size": size, "misc": misc}
            counts[event_type] += 1
            if event_type == 11 and size >= 32:
                aux_flags.append(struct.unpack(endian + "Q", read_at(f, pos + 24, 8))[0])
            next_pos = pos + size
            if event_type == AUXTRACE:
                if size < 48:
                    errors.append({"offset": pos, "error": "AUXTRACE header shorter than 48 bytes"})
                    break
                payload_size, stream_offset, reference, idx, tid, cpu, reserved = struct.unpack(
                    endian + "QQQIIII", read_at(f, pos + 8, 40))
                next_pos += payload_size
                row = {"file_offset": pos, "header_size": size,
                       "payload_file_offset": pos + size, "payload_size": payload_size,
                       "stream_offset": stream_offset, "stream_end": stream_offset + payload_size,
                       "reference": reference, "idx": idx, "tid": tid, "cpu": cpu,
                       "reserved": reserved, "record_end": next_pos}
                physical.append(row)
                if next_pos > data_end:
                    errors.append({"offset": pos, "error": "AUXTRACE payload exceeds data section"})
                    break
                row["payload_sha256"] = hash_region(f, pos + size, payload_size)
            elif event_type == 66:
                # PERF_RECORD_HEADER_TRACING_DATA has an external payload.
                if size < 12:
                    errors.append({"offset": pos, "error": "short tracing-data record"})
                    break
                extra, = struct.unpack(endian + "I", read_at(f, pos + 8, 4))
                next_pos += extra
                if next_pos > data_end:
                    errors.append({"offset": pos, "error": "tracing-data payload exceeds data section"})
                    break
            elif event_type == 81:
                errors.append({"offset": pos, "error": "compressed data unsupported: cannot certify physical body"})
                break
            pos = next_pos
        result.update(physical_scan_complete=(pos == data_end and not errors),
                      physical_scan_end=pos, physical_scan_errors=errors,
                      record_type_counts=dict(counts), physical_auxtrace=physical,
                      aux_flags=aux_flags)
        physical_by_offset = {r["file_offset"]: r for r in physical}
        feature = features.get(AUXTRACE_FEATURE)
        entries = []
        if feature:
            off, size = feature["offset"], feature["size"]
            if size < 8 or off + size > result["file_bytes"]:
                raise ValueError("invalid AUXTRACE feature section")
            nr, = struct.unpack(endian + "Q", read_at(f, off, 8))
            if 8 + 16 * nr > size:
                raise ValueError("AUXTRACE entry count exceeds feature size")
            for ordinal in range(nr):
                file_offset, entry_size = struct.unpack(endian + "QQ", read_at(f, off + 8 + ordinal * 16, 16))
                row = {"ordinal": ordinal, "file_offset": file_offset, "size": entry_size,
                       "within_data": data_offset <= file_offset < data_end,
                       "matches_physical_auxtrace": file_offset in physical_by_offset,
                       "record_header": record_headers.get(file_offset)}
                if file_offset in physical_by_offset:
                    aux = physical_by_offset[file_offset]
                    row.update(header_size_matches=(entry_size == aux["header_size"]),
                               stream_offset=aux["stream_offset"], payload_size=aux["payload_size"],
                               idx=aux["idx"], tid=aux["tid"])
                elif 0 <= file_offset <= result["file_bytes"] - 8:
                    t, m, s = struct.unpack(endian + "IHH", read_at(f, file_offset, 8))
                    row["bytes_interpreted_as_header"] = {"type": t, "misc": m, "size": s}
                entries.append(row)
        occurrence = collections.Counter(r["file_offset"] for r in entries)
        result.update(index_entries=entries, index_entry_count=len(entries),
                      physical_auxtrace_count=len(physical),
                      repeated_index_offsets=[{"file_offset": off, "count": n} for off, n in occurrence.items() if n > 1],
                      unmatched_index_ordinals=[r["ordinal"] for r in entries if not r["matches_physical_auxtrace"]],
                      missing_physical_offsets=[r["file_offset"] for r in physical if r["file_offset"] not in occurrence],
                      physical_total_aux_bytes=sum(r["payload_size"] for r in physical),
                      indexed_valid_aux_bytes_with_repetitions=sum(r.get("payload_size", 0) for r in entries))
        result["index_exactly_matches_physical_auxtrace_order"] = (
            result["physical_scan_complete"] and
            [(r["file_offset"], r["size"]) for r in entries] ==
            [(r["file_offset"], r["header_size"]) for r in physical])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", action="append", default=[], help="TAG=PATH or PATH; repeatable")
    parser.add_argument("--header-audit", help="existing root header JSON, a list with tag/path fields")
    parser.add_argument("--output", help="exclusive-created result JSON; otherwise stdout")
    args = parser.parse_args()
    cases = []
    if args.header_audit:
        cases.extend((r.get("tag"), r["path"]) for r in json.loads(Path(args.header_audit).read_text()))
    for item in args.input:
        cases.append(tuple(item.split("=", 1)) if "=" in item else (None, item))
    if not cases:
        parser.error("at least one --input or --header-audit required")
    results = []
    for tag, path in cases:
        try:
            results.append(audit(path, tag))
        except Exception as exc:
            results.append({"tag": tag, "path": path, "audit_error": repr(exc)})
    output = {"schema": "perf-auxtrace-index-physical-audit-v1", "read_only_inputs": True,
              "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "results": results}
    text = json.dumps(output, indent=2) + "\n"
    if args.output:
        with Path(args.output).open("x", encoding="utf-8") as f:
            f.write(text)
    else:
        print(text, end="")


if __name__ == "__main__":
    main()
