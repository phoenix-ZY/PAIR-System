"""Rebuild feature 18 for an existing little-endian, seekable perf.data copy.

Only the existing feature-18 directory entry changes. Its new index is appended;
the original file, data body, attributes and other metadata remain untouched.
This repairs indexing, not corrupt/missing trace packets or decoder semantics.
"""
import collections
import hashlib
from pathlib import Path
import shutil
import struct


HEADER_BYTES = 104
HEADER_AUXTRACE = 18
PERF_RECORD_AUXTRACE = 71


def _read(f, offset, size):
    f.seek(offset)
    value = f.read(size)
    if len(value) != size:
        raise ValueError("short read at offset %d, expected %d bytes" % (offset, size))
    return value


def _hash_range(path, offset=0, size=None):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        f.seek(offset)
        remaining = path.stat().st_size - offset if size is None else size
        if remaining < 0:
            raise ValueError("negative hash range")
        while remaining:
            block = f.read(min(1024 * 1024, remaining))
            if not block:
                raise ValueError("short read while hashing")
            h.update(block)
            remaining -= len(block)
    return h.hexdigest()


def _section_ok(offset, size, file_size):
    return 0 <= offset <= file_size and 0 <= size <= file_size - offset


def _index_payload(f, offset, size):
    if size < 8:
        return {"offset": offset, "size": size, "valid_layout": False,
                "issue": "index section shorter than nr field", "entries": []}
    nr = struct.unpack("<Q", _read(f, offset, 8))[0]
    available = (size - 8) // 16
    count = min(nr, available)
    entries = [list(struct.unpack("<QQ", _read(f, offset + 8 + 16 * i, 16))) for i in range(count)]
    return {"offset": offset, "size": size, "declared_nr": nr,
            "valid_layout": size == 8 + 16 * nr, "entries": entries,
            "truncated_entry_count": max(0, nr - available)}


def reindex(src, dst):
    """Create dst exclusively and return provenance/validation as a dictionary.

    Raises on unsupported headers, malformed body boundaries, existing dst or
    failed preservation checks. A failed newly created derivative is retained
    for inspection; the source is never opened for writing.
    """
    src, dst = Path(src).resolve(), Path(dst).resolve()
    if src == dst:
        raise ValueError("source and destination must differ")
    if not src.is_file():
        raise ValueError("source must be a regular perf.data file")
    if dst.exists():
        raise FileExistsError("refuse to overwrite derivative: " + str(dst))
    before_stat = src.stat()
    file_size = before_stat.st_size
    entries, aux_payloads = [], []
    record_counts = collections.Counter()
    with src.open("rb") as f:
        header = _read(f, 0, HEADER_BYTES)
        if header[:8] != b"PERFILE2":
            raise ValueError("only little-endian PERFILE2 seekable files are supported")
        header_size, attr_size = struct.unpack_from("<QQ", header, 8)
        if header_size != HEADER_BYTES:
            raise ValueError("unsupported perf_file_header size: %d" % header_size)
        attrs_off, attrs_size, data_off, data_size, event_off, event_size = struct.unpack_from("<QQQQQQ", header, 24)
        words = struct.unpack_from("<QQQQ", header, 72)
        features = [i for i in range(256) if words[i // 64] & (1 << (i % 64))]
        if HEADER_AUXTRACE not in features:
            raise ValueError("feature 18 is absent; this tool does not resize the feature directory")
        # Compressed records need a separate decoder, not a bytewise AUX scan.
        if 27 in features:
            raise ValueError("compressed perf.data is unsupported")
        for name, offset, size in (("attrs", attrs_off, attrs_size), ("data", data_off, data_size),
                                   ("event_types", event_off, event_size)):
            if not _section_ok(offset, size, file_size):
                raise ValueError("invalid %s section bounds" % name)
        if data_off < header_size or not data_size:
            raise ValueError("invalid or empty data section")
        data_end = data_off + data_size
        directory_size = len(features) * 16
        if not _section_ok(data_end, directory_size, file_size):
            raise ValueError("feature directory extends beyond file")
        descriptor = data_end + features.index(HEADER_AUXTRACE) * 16
        old_offset, old_size = struct.unpack("<QQ", _read(f, descriptor, 16))
        if not _section_ok(old_offset, old_size, file_size):
            raise ValueError("feature 18 section extends beyond file")
        old_index = _index_payload(f, old_offset, old_size)
        pos = data_off
        while pos < data_end:
            if data_end - pos < 8:
                raise ValueError("trailing partial event header at %d" % pos)
            kind, misc, size = struct.unpack("<IHH", _read(f, pos, 8))
            if size < 8 or size > data_end - pos:
                raise ValueError("invalid event size %d at %d" % (size, pos))
            record_counts[kind] += 1
            next_pos = pos + size
            if kind == PERF_RECORD_AUXTRACE:
                if size < 48:
                    raise ValueError("AUXTRACE header shorter than 48 bytes at %d" % pos)
                payload_size = struct.unpack("<Q", _read(f, pos + 8, 8))[0]
                if payload_size > data_end - next_pos:
                    raise ValueError("AUXTRACE payload extends beyond data section at %d" % pos)
                # perf auxtrace_index__auxtrace_event stores header.size, NOT
                # the AUX payload size, as the second element of every entry.
                entries.append((pos, size))
                aux_payloads.append({"event_file_offset": pos, "event_header_size": size,
                                     "payload_file_offset": next_pos, "payload_size": payload_size})
                next_pos += payload_size
            pos = next_pos
        if pos != data_end:
            raise ValueError("event scan did not end exactly at data_end")
        if not entries:
            raise ValueError("no physical AUXTRACE records found; refusing empty-index repair")

    before_hash = _hash_range(src)
    body_before = _hash_range(src, data_off, data_size)
    new_offset = (file_size + 7) & ~7
    new_size = 8 + len(entries) * 16
    with src.open("rb") as fin, dst.open("xb+") as fout:
        shutil.copyfileobj(fin, fout, length=1024 * 1024)
        if fout.tell() != file_size:
            raise ValueError("source size changed during copy; derivative retained")
        fout.write(b"\0" * (new_offset - file_size))
        fout.write(struct.pack("<Q", len(entries)))
        for offset, size in entries:
            fout.write(struct.pack("<QQ", offset, size))
        fout.seek(descriptor)
        fout.write(struct.pack("<QQ", new_offset, new_size))
        fout.flush()

    after_stat = src.stat()
    source_unchanged = (before_stat.st_size == after_stat.st_size
                        and before_stat.st_mtime_ns == after_stat.st_mtime_ns
                        and _hash_range(src) == before_hash)
    body_after = _hash_range(dst, data_off, data_size)
    prefix_same = _hash_range(src, 0, descriptor) == _hash_range(dst, 0, descriptor)
    tail_offset = descriptor + 16
    suffix_same = (_hash_range(src, tail_offset, file_size - tail_offset)
                   == _hash_range(dst, tail_offset, file_size - tail_offset))
    with dst.open("rb") as f:
        actual_descriptor = struct.unpack("<QQ", _read(f, descriptor, 16))
        new_index = _index_payload(f, new_offset, new_size)
    if not (source_unchanged and body_before == body_after and prefix_same and suffix_same
            and actual_descriptor == (new_offset, new_size) and new_index["valid_layout"]
            and new_index["entries"] == [list(e) for e in entries]
            and dst.stat().st_size == new_offset + new_size):
        raise ValueError("post-copy preservation/index check failed; derivative retained at " + str(dst))
    old_counts = collections.Counter(tuple(e) for e in old_index["entries"])
    new_counts = collections.Counter(entries)
    differences = {"removed_entries_with_multiplicity": [list(e) for e in (old_counts - new_counts).elements()],
                   "added_entries_with_multiplicity": [list(e) for e in (new_counts - old_counts).elements()],
                   "old_duplicate_entries": [{"entry": list(e), "count": n} for e, n in old_counts.items() if n > 1],
                   "ordered_entries_changed": old_index["entries"] != new_index["entries"]}
    return {"schema": "perf_auxtrace_reindex_v1", "source": str(src), "derived": str(dst),
            "source_sha256_before": before_hash, "source_unchanged": source_unchanged,
            "derived_sha256": _hash_range(dst), "source_bytes": file_size, "derived_bytes": dst.stat().st_size,
            "data_section": {"offset": data_off, "size": data_size, "end": data_end,
                             "body_sha256_before": body_before, "body_sha256_after": body_after,
                             "body_identical": body_before == body_after},
            "scan_ended_at_data_end": True, "record_counts": dict(record_counts), "physical_auxtrace": aux_payloads,
            "feature_directory_entry_offset": descriptor, "features": features,
            "old_index": old_index, "new_index": new_index, "index_difference": differences,
            "all_original_bytes_except_feature18_descriptor_identical": prefix_same and suffix_same,
            "semantics": "Only feature 18's directory descriptor changed; a replacement index was appended. Original body, attributes, image mappings and old index bytes remain identical. This is not a trace-integrity or PMU-label certification."}
