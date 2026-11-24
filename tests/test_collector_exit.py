"""Natural exit races must not hide measurement or workload failures."""
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'collection'))
from adaptive_collect import normal_exit_tail
from resident_capture_v3 import PerfExited, PerfRecord


class CollectorExitTests(unittest.TestCase):
    def processes(self,target_code=0,perf_code=0):
        child=Mock();child.poll.return_value=target_code
        recorder=Mock();recorder.p.poll.return_value=perf_code
        return child,recorder,Mock()

    def test_delayed_target_notification_after_successful_perf_exit(self):
        child,recorder,event=self.processes()
        child.poll.side_effect=[None,0]
        self.assertTrue(normal_exit_tail(PerfExited(0,'enable'),child,recorder,event))
        event.wait.assert_called_once_with(2.)

    def test_target_still_running_is_failure(self):
        child,recorder,event=self.processes(None)
        self.assertFalse(normal_exit_tail(PerfExited(0,'enable'),child,recorder,event))

    def test_crashed_target_or_failed_recorder_is_failure(self):
        for target,perf in [(-11,0),(0,1),(1,0)]:
            child,recorder,event=self.processes(target,perf)
            self.assertFalse(normal_exit_tail(PerfExited(perf,'disable'),child,recorder,event))

    def test_unrelated_errors_are_not_hidden_by_target_exit(self):
        for error in [OSError('disk full'),RuntimeError('unexpected ACK'),ValueError('bad counters')]:
            child,recorder,event=self.processes()
            self.assertFalse(normal_exit_tail(error,child,recorder,event))
            event.wait.assert_not_called()

    def test_real_exited_recorder_raises_typed_status(self):
        for code in [0,7]:
            p=subprocess.Popen([sys.executable,'-c',f'raise SystemExit({code})'])
            p.wait()
            recorder=object.__new__(PerfRecord);recorder.p=p
            with self.assertRaises(PerfExited) as caught:recorder.control('enable')
            self.assertEqual(caught.exception.returncode,code)
            self.assertEqual(caught.exception.operation,'enable')


if __name__=='__main__':unittest.main()
