import importlib.util
from pathlib import Path
import sys
import unittest
import numpy as np
from scipy.sparse import csr_matrix

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collection"))
from free_running import pmu_bounds
from discover_phases import cluster_codes, normalized_signature


class ContinuousCollectionContracts(unittest.TestCase):
    def test_pmu_bounds_include_enable_disable_uncertainty(self):
        burst = {}
        for name, raw, clock in zip("ABCD", [100, 120, 220, 250], [0, 20, 120, 150]):
            record = dict(valid=True, tid=1, starttime_ticks=7,
                          raw=dict(instructions=raw, cycles=raw * 2),
                          time_running_ns=clock, time_enabled_ns=clock)
            burst[name] = dict(records=[record])
        result = pmu_bounds(burst)
        self.assertEqual(result["lower"]["instructions"], 100)
        self.assertEqual(result["upper"]["instructions"], 150)
        self.assertEqual(result["relative_width"]["instructions"], .4)
        burst["D"]["records"][0]["starttime_ticks"] = 8
        with self.assertRaises(ValueError):
            pmu_bounds(burst)

    def test_same_function_can_have_distinct_code_paths(self):
        matrix = csr_matrix([[.9, .1, 0], [.8, .2, 0], [0, .1, .9]])
        representatives, assignment, distance = cluster_codes(matrix, .3)
        self.assertEqual(representatives, [0, 2])
        self.assertEqual(assignment, [0, 0, 1])
        self.assertAlmostEqual(distance[1], .1)

    def test_aslr_does_not_change_signature(self):
        a = dict(instructions=4, code64=[[0x1040, 3], [0x1080, 1]])
        b = dict(instructions=4, code64=[[0x3040, 3], [0x3080, 1]])
        one = normalized_signature(a, [(0x1000, 0x2000, 0, "/binary")], "/binary")
        two = normalized_signature(b, [(0x3000, 0x4000, 0, "/binary")], "/binary")
        self.assertEqual(one, two)


if __name__ == "__main__":
    unittest.main()

