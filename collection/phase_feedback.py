"""Asynchronous PT previews and a bounded code-novelty sampling policy."""
import subprocess
import time

from discover_phases import mappings, normalized_signature, prepare_trace, read_json
from free_running import write_json


def budget_interval(mean_burst_bytes, used_bytes, limit_bytes, expected_seconds, age_s):
    """Spread the remaining trace budget over the expected remaining execution.

    The baseline is an estimate, so retain a tail horizon after its predicted end.
    This is a resource floor on the novelty policy, not evidence of phase coverage.
    """
    if not expected_seconds or mean_burst_bytes <= 0:
        return 0.
    remaining = max(1, limit_bytes-used_bytes)
    horizon = max(expected_seconds-age_s, .1*expected_seconds, 1.)
    return mean_burst_bytes*horizon/(.8*remaining)


def preview_burst(directory, plugin, cpu, executable):
    started = time.monotonic()
    result = dict(directory=directory.name)
    try:
        trace, _, _ = prepare_trace(directory)
        output = directory / "preview-code.json"
        if not output.exists():
            argv = ["taskset", "-c", str(cpu), "perf", "script", "--ns", "-i", str(trace),
                    "--itrace=i1024ibxe", "--dlfilter", str(plugin), "--dlarg", str(output),
                    "-F", "tid,time,ip,ipc"]
            with (directory / "preview.stderr").open("w") as stderr:
                subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=stderr, check=True, timeout=120)
        profile = read_json(output)
        if profile["errors"] or not profile["instructions"]:
            raise ValueError("Invalid preview decoding")
        signature, main, unknown = normalized_signature(profile, mappings(directory / "maps.txt"), executable)
        if unknown > .01 or not signature:
            raise ValueError("Preview executable mappings incomplete")
        total = sum(signature.values())
        burst = read_json(directory / "burst.json")
        result.update(status="accepted", signature={k:v/total for k,v in signature.items()},
                      samples=profile["samples"], instructions=profile["instructions"],
                      age_s=burst["age_s"], target_fraction=main, unresolved_fraction=unknown,
                      burst_s=burst["requested_seconds"],
                      pmu_width=max(burst["bounds"]["relative_width"].values()))
    except Exception as error:
        result.update(status="rejected", error=repr(error))
    result["processing_s"] = time.monotonic() - started
    write_json(directory / "preview.json", result)
    return result


class SamplingPolicy:
    def __init__(self, interval=.25, burst=.0005, expected_seconds=None):
        self.minimum_interval = .05
        self.maximum_interval = min(5., max(.1, expected_seconds / 50)) if expected_seconds else 5.
        self.interval = min(interval, self.maximum_interval)
        self.burst = burst
        self.prototypes = []
        self.stable = 0
        self.previous_signature = None
        self.previous_group = None

    def observe(self, result):
        before = self.interval
        if result["status"] != "accepted":
            self.interval = max(self.minimum_interval, self.interval / 2)
            self.burst = min(.0025, self.burst * 2)
            return dict(reason="preview_failed", interval_before=before, interval_after=self.interval,
                        burst_after=self.burst)
        signature = result["signature"]
        distances = [1 - sum(min(v, other.get(k, 0)) for k,v in signature.items())
                     for other in self.prototypes]
        distance = min(distances, default=1.)
        group = min(range(len(distances)), key=distances.__getitem__) if distances else 0
        transition_distance = (1 - sum(min(v, self.previous_signature.get(k, 0))
                                      for k,v in signature.items())) if self.previous_signature else 0.
        if distance > .15:
            self.prototypes.append(signature)
            group = len(self.prototypes) - 1
            self.stable = 0
            self.interval = max(self.minimum_interval, self.interval / 2)
            reason = "new_code_distribution"
        elif group != self.previous_group or transition_distance > .15:
            self.stable = 0
            self.interval = max(self.minimum_interval, self.interval / 2)
            reason = "recurring_phase_transition"
        else:
            self.stable += 1
            if self.stable >= 3:
                self.interval = min(self.maximum_interval, self.interval * 1.5)
            reason = "repeated_code_distribution"
        self.previous_signature = signature
        self.previous_group = group
        if result["instructions"] < 262144 or result["pmu_width"] > .25:
            self.burst = min(.0025, max(self.burst, result["burst_s"] * 2))
        elif result["instructions"] > 1048576 and result["pmu_width"] < .10:
            self.burst = max(.00025, self.burst / 2)
        return dict(reason=reason, distance=distance, interval_before=before,
                    interval_after=self.interval, burst_after=self.burst,
                    preview_groups=len(self.prototypes), group=group,
                    transition_distance=transition_distance)
