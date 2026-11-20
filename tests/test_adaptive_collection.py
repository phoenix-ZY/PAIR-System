import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"collection"))
from phase_feedback import SamplingPolicy
from spec_collect import command_rows
from export_representatives import temporal_representatives
from discover_phases import capture_age_bounds
from discover_phases import cluster_codes
import numpy as np
from scipy.sparse import csr_matrix
import tempfile


class AdaptiveContracts(unittest.TestCase):
    def result(self, signature, **kwargs):
        return dict(status="accepted",signature=signature,instructions=500000,
                    pmu_width=.15,burst_s=.0005,**kwargs)

    def test_stability_slows_and_new_path_accelerates(self):
        policy=SamplingPolicy(expected_seconds=100)
        policy.observe(self.result({"a":1.}))
        fast=policy.interval
        for _ in range(8):
            policy.observe(self.result({"a":1.}))
        slow=policy.interval
        self.assertGreater(slow,fast)
        result=policy.observe(self.result({"b":1.}))
        self.assertEqual(result["reason"],"new_code_distribution")
        self.assertLess(policy.interval,slow)
        self.assertLessEqual(policy.interval,policy.maximum_interval)

    def test_short_runs_keep_a_dense_exploration_ceiling(self):
        policy=SamplingPolicy(expected_seconds=2)
        for _ in range(20):
            policy.observe(self.result({"a":1.}))
        self.assertLessEqual(policy.interval,.1)

    def test_return_to_known_phase_resets_stability(self):
        policy=SamplingPolicy()
        policy.observe(self.result({"a":1.}))
        policy.observe(self.result({"b":1.}))
        for _ in range(8):
            policy.observe(self.result({"b":1.}))
        slow=policy.interval
        change=policy.observe(self.result({"a":1.}))
        self.assertEqual(change["reason"],"recurring_phase_transition")
        self.assertLess(policy.interval,slow)
        self.assertEqual(len(policy.prototypes),2)

    def test_uncertain_short_gate_increases_duration(self):
        policy=SamplingPolicy()
        result=self.result({"a":1.})
        result.update(pmu_width=.5,instructions=10000,burst_s=.0005)
        policy.observe(result)
        self.assertGreaterEqual(policy.burst,.001)

    def test_spec_commands_preserve_quoted_arguments(self):
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/"cmd"
            p.write_text("-E HOME /unused\n-N C\n-k -o 'a b.out' -e err /bin/prog 'arg with space'\n")
            rows=command_rows(p)
        self.assertEqual(rows,[(['/bin/prog','arg with space'],{'-o':'a b.out','-e':'err'})])

    def test_temporal_selection_uses_distinct_bursts_and_excludes_startup(self):
        rows=[dict(id=str(i),cluster=0,burst=f"b{i//2}",age_s=float(i),
                   startup=i<2,label_eligible=i!=4,distance_to_representative=.1,
                   cycles=100*i) for i in range(12)]
        groups=[dict(cluster=0,representative=rows[0],training_eligible=True)]
        first=temporal_representatives(groups,rows,3)
        for row in rows:
            row["cycles"]*=10000
        second=temporal_representatives(groups,rows,3)
        selected=[r["representative"] for r in first]
        self.assertEqual(len({r["burst"] for r in selected}),3)
        self.assertTrue(all(not r["startup"] and r["label_eligible"] for r in selected))
        self.assertEqual([r["representative"]["id"] for r in first],
                         [r["representative"]["id"] for r in second])

    def test_capture_age_uses_controller_bracket_not_perf_clock(self):
        burst=dict(A=dict(call_before_ns=1_100_000_000),D=dict(call_after_ns=1_103_000_000),
                   age_s=.099,perf_time_ns=64_100_000_000)
        run=dict(launch_clock_ns=1_000_000_000,runtime_s=2.)
        self.assertEqual(capture_age_bounds(burst,run),(.1,.103))
        burst['D']['call_after_ns']=4_000_000_000
        with self.assertRaises(ValueError):capture_age_bounds(burst,run)

    def test_vectorized_grouping_preserves_sparse_decisions_and_distances(self):
        rng=np.random.default_rng(31)
        rows=rng.random((120,70))
        rows[rows<.8]=0
        rows/=rows.sum(axis=1)[:,None]
        matrix=csr_matrix(np.vstack([rows,rows[:20],rows[:20]]))
        representatives=[];assignment=[];distances=[]
        for i in range(matrix.shape[0]):
            ds=[float(abs(matrix.getrow(i)-matrix.getrow(k)).sum())/2 for k in representatives]
            k=int(np.argmin(ds)) if ds else -1
            if k<0 or ds[k]>.3:
                representatives.append(i);k=len(representatives)-1;distance=0.
            else:distance=ds[k]
            assignment.append(k);distances.append(distance)
        self.assertEqual(cluster_codes(matrix,.3),(representatives,assignment,distances))


if __name__=="__main__":
    unittest.main()
