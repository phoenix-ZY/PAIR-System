"""ctypes ABI for pmu_counter.c, with raw persistent snapshots.

Linux build: cc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared pmu_counter.c -o pmu_counter.so
Linux self-check: python3 pmu_counter.py --library ./pmu_counter.so --self-test

The controller should snapshot before issuing PT enable, after its ACK, before
PT disable, and after its ACK. Preserve every record's read bracket and every
control-command bracket. Across-TID reads and PT ACKs are not atomic. Counter
deltas, lifecycle rejection, scheduling/multiplexing acceptance and outer/inner
window rules belong to the controller; this wrapper does not scale or infer CPI.
"""
from __future__ import annotations

import argparse
import ctypes as C
from dataclasses import dataclass
import errno
import json
from pathlib import Path
import threading
import time

EVENTS = ('instructions', 'cycles', 'branches', 'branch_misses')
ABI_VERSION = 1
VALID = 1 << 3
_LOCK = threading.RLock()


class CounterRecord(C.Structure):
    _fields_ = [
        ("abi_version", C.c_uint32), ("tid", C.c_int32),
        ("tgid", C.c_int32), ("error_no", C.c_int32),
        ("starttime_ticks", C.c_uint64),
        ("mono_before_ns", C.c_uint64), ("mono_after_ns", C.c_uint64),
        ("time_enabled_ns", C.c_uint64), ("time_running_ns", C.c_uint64),
        ("value", C.c_uint64 * 4), ("event_id", C.c_uint64 * 4),
        ("flags", C.c_uint32), ("reserved", C.c_uint32),
    ]

    def as_dict(self):
        return {
            "abi_version": self.abi_version, "tid": self.tid, "tgid": self.tgid,
            "starttime_ticks": self.starttime_ticks, "error_no": self.error_no,
            "valid": bool(self.flags & VALID), "flags": self.flags,
            "mono_before_ns": self.mono_before_ns, "mono_after_ns": self.mono_after_ns,
            "time_enabled_ns": self.time_enabled_ns, "time_running_ns": self.time_running_ns,
            "raw": dict(zip(EVENTS, self.value)),
            "event_ids": dict(zip(EVENTS, self.event_id)),
        }


class CounterError(OSError):
    def __init__(self, error_no, message, records=None):
        super().__init__(error_no, message)
        self.records = [] if records is None else records


@dataclass(frozen=True)
class Snapshot:
    call_before_ns: int
    call_after_ns: int
    records: list[dict]

    def as_dict(self):
        return {"call_before_ns": self.call_before_ns, "call_after_ns": self.call_after_ns,
                "records": self.records}


class PersistentCounters:
    """One active native context per loaded shared-library instance; serialized API."""

    def __init__(self, tids, library=None):
        values = list(tids)
        if not values or any(isinstance(x, bool) or not isinstance(x, int) or x <= 0 for x in values):
            raise ValueError("tids must be a nonempty sequence of positive integers")
        if len(values) != len(set(values)):
            raise ValueError("duplicate TIDs are not allowed")
        self.tids = values
        self._active = False
        path = Path(library) if library is not None else Path(__file__).with_suffix(".so")
        self.library_path = str(path.resolve())
        self.lib = C.CDLL(self.library_path, use_errno=True)
        self.lib.pmu_counter_abi_version.argtypes = []
        self.lib.pmu_counter_abi_version.restype = C.c_uint
        self.lib.pmu_counter_record_size.argtypes = []
        self.lib.pmu_counter_record_size.restype = C.c_size_t
        self.lib.pmu_counter_count.argtypes = []
        self.lib.pmu_counter_count.restype = C.c_size_t
        self.lib.pmu_counter_last_error.argtypes = []
        self.lib.pmu_counter_last_error.restype = C.c_char_p
        self.lib.pmu_counter_init.argtypes = [C.c_char_p]
        self.lib.pmu_counter_init.restype = C.c_int
        self.lib.pmu_counter_snapshot.argtypes = [C.POINTER(CounterRecord), C.c_size_t]
        self.lib.pmu_counter_snapshot.restype = C.c_int
        self.lib.pmu_counter_close.argtypes = []
        self.lib.pmu_counter_close.restype = C.c_int
        if self.lib.pmu_counter_abi_version() != ABI_VERSION or self.lib.pmu_counter_record_size() != C.sizeof(CounterRecord):
            raise RuntimeError("pmu_counter C/Python ABI mismatch")
        # Allocate before enabling native resources, so allocation failure leaks no FDs.
        self._buffer = (CounterRecord * len(values))()
        with _LOCK:
            if self.lib.pmu_counter_init(",".join(map(str, values)).encode("ascii")) < 0:
                self._raise()
            self._active = True
            if self.lib.pmu_counter_count() != len(values):
                self.close()
                raise RuntimeError("native counter TID count mismatch")

    def _raise(self, records=None):
        error = C.get_errno() or errno.EIO
        message = (self.lib.pmu_counter_last_error() or b"counter error").decode("utf-8", "replace")
        raise CounterError(error, message, records)

    def snapshot(self):
        with _LOCK:
            if not self._active:
                raise CounterError(errno.ENODEV, "counter context is closed")
            before = time.monotonic_ns()
            rc = self.lib.pmu_counter_snapshot(self._buffer, len(self.tids))
            error = C.get_errno()
            after = time.monotonic_ns()
            records = [r.as_dict() for r in self._buffer]
            if rc < 0:
                C.set_errno(error)
                self._raise(records)
            if rc != len(self.tids) or any(not r["valid"] or r["error_no"] for r in records):
                raise CounterError(errno.EPROTO, "native snapshot returned inconsistent status", records)
            return Snapshot(before, after, records)

    def close(self):
        with _LOCK:
            if self._active:
                rc = self.lib.pmu_counter_close()
                self._active = False  # Native cleanup always releases descriptors.
                if rc < 0:
                    self._raise()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if exc_type is None:
            self.close()
        else:
            try:
                self.close()
            except CounterError:
                pass  # Preserve the primary exception; native descriptors are closed.
        return False


def self_test(library):
    tid = threading.get_native_id()
    with PersistentCounters([tid], library) as counters:
        before = counters.snapshot()
        checksum = 0
        for i in range(200_000):
            checksum = (checksum * 33 + (i ^ (i >> 3))) & 0xFFFFFFFF
        after = counters.snapshot()
    a, b = before.records[0], after.records[0]
    assert a["tid"] == b["tid"] == tid
    assert a["starttime_ticks"] == b["starttime_ticks"]
    assert a["event_ids"] == b["event_ids"] and len(set(a["event_ids"].values())) == 4
    assert a["mono_before_ns"] <= a["mono_after_ns"] <= b["mono_before_ns"] <= b["mono_after_ns"]
    delta = {k: b["raw"][k] - a["raw"][k] for k in EVENTS}
    enabled = b["time_enabled_ns"] - a["time_enabled_ns"]
    running = b["time_running_ns"] - a["time_running_ns"]
    assert all(v >= 0 for v in delta.values())
    assert delta["instructions"] > 0 and delta["cycles"] > 0 and delta["branches"] > 0
    assert enabled >= running > 0
    return {"status": "self_test_pass", "tid": tid, "ABI_bytes": C.sizeof(CounterRecord),
            "before": before.as_dict(), "after": after.as_dict(), "delta_raw": delta,
            "delta_time_enabled_ns": enabled, "delta_time_running_ns": running,
            "running_fraction": running / enabled, "checksum": checksum,
            "scope": "Own-thread smoke check only; not an overhead, precise PT-boundary, or TID-lifecycle validation."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, default=Path(__file__).with_suffix(".so"))
    parser.add_argument("--self-test", action="store_true", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(self_test(args.library), indent=2))
    except CounterError as exc:
        print(json.dumps({"status": "counter_error", "errno": exc.errno,
                          "message": str(exc), "records": exc.records}, indent=2))
        raise SystemExit(1)
