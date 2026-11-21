"""Exercise ordered input dependencies and official group validation on Linux."""
import argparse
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"collection"))
from resident_capture_v3 import sha
from spec_sequence import catalog_layout, run_sequence
from phase_feedback import budget_interval


class SequenceContracts(unittest.TestCase):
    def fixture(self, folder, bad_comparison=False):
        root=Path(folder)
        inputs=root/"inputs"
        inputs.mkdir()
        scripts={"first.py":"from pathlib import Path\nPath('stats').write_text('41')\nPath('answer').write_text('intermediate')\n",
                 "second.py":"from pathlib import Path\nPath('answer').write_text(str(int(Path('stats').read_text())+1))\n",
                 "check.py":"from pathlib import Path\nassert Path('answer').read_text() == '"+("wrong" if bad_comparison else "42")+"'\n"}
        for name,text in scripts.items():
            (inputs/name).write_text(text)
        setup=root/"setup"
        setup.mkdir()
        binary=str(Path(sys.executable).resolve())
        # SPEC runsetup installs a byte-identical executable at a different path.
        shutil.copy2(binary,setup/"official-executable")
        (setup/"speccmds.cmd").write_text("".join(
            f"-o call{i}.out -e call{i}.err {shlex.join([str(setup/'official-executable'),name])}\n"
            for i,name in enumerate(["first.py","second.py"])))
        (setup/"compare.cmd").write_text(shlex.join([binary,"check.py"])+"\n")
        catalog=dict(name="fake.sequence",family="fake",provenance=dict(
            setup_commands=str(setup/"speccmds.cmd"),config=str(root/"suite/config/mock.cfg")),
            cases=[dict(binary=binary,binary_sha256=sha(binary),args=[name],stdin=None,
                        inputs=str(inputs),size="test",instance=f"fake/test/cmd-{i:02d}")
                   for i,name in enumerate(["first.py","second.py"])],
            input_sha256={str(inputs):{p.name:sha(p) for p in inputs.iterdir()}})
        path=root/"catalog.json"
        path.write_text(json.dumps(catalog))
        args=argparse.Namespace(catalog=path,output=root/"run",baseline=None,mode="baseline",
            measurement_lock=root/"measurement.lock",max_seconds=3.,raw_limit_bytes=1024,
            min_free_bytes=0,cpu=min(os.sched_getaffinity(0)),build=root,pmu_library=root/"unused",
            burst=.0005,interval=.25,initial_delay=0.,warmup_limit=2.,warmup_fraction=.05)
        return args,catalog

    def test_dependency_outputs_survive_and_validation_waits_for_last_call(self):
        with tempfile.TemporaryDirectory() as folder:
            args,_=self.fixture(folder)
            result=run_sequence(args)
            self.assertEqual(result["status"],"completed")
            self.assertEqual(len(result["invocations"]),2)
            self.assertEqual((args.output/"work/answer").read_text(),"42")
            for row in result["invocations"]:
                record=json.loads((args.output/row["directory"]/"spec-run.json").read_text())
                self.assertEqual(record["status"],"completed")
                self.assertEqual(record["validation"]["scope"],"official complete invocation sequence")
                self.assertEqual(record["validation"]["evidence_sha256"],sha(args.output/"validation.json"))

    def test_failed_official_comparison_never_promotes_invocations(self):
        with tempfile.TemporaryDirectory() as folder:
            args,_=self.fixture(folder,bad_comparison=True)
            with self.assertRaisesRegex(ValueError,"validation failed"):
                run_sequence(args)
            result=json.loads((args.output/"sequence.json").read_text())
            self.assertEqual(result["status"],"failed")
            for row in result["invocations"]:
                record=json.loads((args.output/row["directory"]/"spec-run.json").read_text())
                self.assertEqual(record["status"],"executed_unvalidated")

    def test_pass_dependency_hash_records_the_actual_generated_statistics(self):
        with tempfile.TemporaryDirectory() as folder:
            args,catalog=self.fixture(folder)
            for index,case in enumerate(catalog["cases"]):
                case["args"] += ["--pass",str(index+1),"--stats","stats"]
            catalog["cases"][1]["prerequisite"]="pass-1 statistics"
            commands=Path(catalog["provenance"]["setup_commands"])
            commands.write_text("".join(f"-o call{i}.out -e call{i}.err "+
                shlex.join([str(commands.parent/'official-executable'),*case['args']])+"\n"
                for i,case in enumerate(catalog["cases"])))
            args.catalog.write_text(json.dumps(catalog))
            result=run_sequence(args)
            self.assertEqual(result["generated_dependencies"]["1"],
                             {"stats":sha(args.output/"work/stats")})

    def test_changed_input_is_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as folder:
            args,_=self.fixture(folder)
            (Path(folder)/"inputs/first.py").write_text("raise RuntimeError('modified')")
            with self.assertRaisesRegex(ValueError,"input tree changed"):
                run_sequence(args)
            self.assertFalse((args.output/"invocations").exists())

    def test_mismatched_invocation_or_unknown_dependency_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            _,catalog=self.fixture(folder)
            catalog["cases"][1]["prerequisite"]="unregistered preprocessing"
            with self.assertRaisesRegex(ValueError,"Unsupported prerequisite"):
                catalog_layout(catalog)
            del catalog["cases"][1]["prerequisite"]
            catalog["cases"][1]["args"]=["different.py"]
            with self.assertRaisesRegex(ValueError,"differs"):
                catalog_layout(catalog)

    def test_budget_floor_preserves_a_tail_and_slows_as_space_is_used(self):
        early=budget_interval(1_000_000,10_000_000,100_000_000,100,0)
        late=budget_interval(1_000_000,90_000_000,100_000_000,100,0)
        self.assertGreater(late,early)
        self.assertGreater(budget_interval(1_000_000,90_000_000,100_000_000,100,120),0)
        self.assertEqual(budget_interval(1_000_000,0,100_000_000,None,0),0)


if __name__=="__main__":
    unittest.main()
