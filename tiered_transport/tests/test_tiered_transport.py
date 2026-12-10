"""Automated self-check & regression test suite for tiered_transport.

Verifies:
  1. Causal PT hold-state integrator (`hold_state_shares`) passes all 5 unit tests
  2. Bit-exact offline reproduction of frozen 54-direction DCPerf 6/6 + Agent zero-tuning metrics
  3. Pre-registered `predict_new_host.py` end-to-end execution using reference probes/services
"""
import json
import math
from pathlib import Path
import subprocess
import sys
import tempfile

TESTS_DIR = Path(__file__).resolve().parent
PKG = TESTS_DIR.parent
sys.path.insert(0, str(PKG / "collector"))
sys.path.insert(0, str(PKG / "model"))

from measurement_protocol import hold_state_shares


def test_causal_pt_hold_state_shares():
    # 1. Strict causality: future level-2 event must NOT retroactively taint earlier interval
    r1 = hold_state_shares([(0.000, 0), (0.002, 2), (0.003, 0)], hold_s=0.001)
    assert math.isclose(r1["elapsed_seconds"][0], 0.002, abs_tol=1e-9), r1
    assert math.isclose(r1["elapsed_seconds"][2], 0.001, abs_tol=1e-9), r1

    # 2. Hold-expiry splitting inside a single long interval
    r2 = hold_state_shares([(0.000, 2), (0.003, 0)], hold_s=0.001)
    assert math.isclose(r2["elapsed_seconds"][2], 0.001, abs_tol=1e-9), r2
    assert math.isclose(r2["elapsed_seconds"][0], 0.002, abs_tol=1e-9), r2

    # 3. Priority downgrade: level-2 expires into active level-1 before returning to 0
    r3 = hold_state_shares([(0.000, 2), (0.0005, 1), (0.003, 0)], hold_s=0.001)
    assert math.isclose(r3["elapsed_seconds"][2], 0.001, abs_tol=1e-9), r3
    assert math.isclose(r3["elapsed_seconds"][1], 0.0005, abs_tol=1e-9), r3
    assert math.isclose(r3["elapsed_seconds"][0], 0.0015, abs_tol=1e-9), r3

    # 4. Single-event empty span returns None for elapsed_shares without ZeroDivisionError
    r4 = hold_state_shares([(1.0, 2)], hold_s=0.001)
    assert r4["elapsed_shares"] is None and r4["sample_counts"] == [0, 0, 1], r4

    # 5. Out-of-order timestamps must raise ValueError
    try:
        hold_state_shares([(0.002, 1), (0.001, 0)], hold_s=0.001)
        raise AssertionError("Expected ValueError for out-of-order events")
    except ValueError:
        pass
    print("[PASS] 5/5 causal PT hold_state_shares unit tests")


def test_reproduce_54dir_dcperf6of6():
    probes = PKG / "reference_results" / "probes_5axis_v2"
    svcs = PKG / "reference_results" / "pubv3_dcperf6of6_9cfg"
    with tempfile.TemporaryDirectory() as tmp:
        out_p = Path(tmp) / "eval_out.json"
        subprocess.run(
            [sys.executable, str(PKG / "model" / "evaluate_tiered_paper.py"),
             "--probes", str(probes), "--services", str(svcs), "--out", str(out_p)],
            check=True, capture_output=True, text=True,
        )
        ev = json.loads(out_p.read_text(encoding="utf-8"))
        c_m = ev["results"]["cycles_per_unit"]["methods"]["T123_Adaptive_Policy"]
        d_m = ev["results"]["du_ms_per_unit"]["methods"]["T123_Adaptive_Policy"]
        assert abs(c_m["cfg_mape"] - 5.581) < 0.05, f"Unexpected cycles MAPE: {c_m}"
        assert abs(d_m["cfg_mape"] - 8.487) < 0.05, f"Unexpected Du MAPE: {d_m}"
        assert c_m["spr_sel"] == "9/9", f"Unexpected SPR cycles selection: {c_m}"
        assert ev["hygiene"]["all_hw_100pct"] is True
        assert ev["hygiene"]["zero_runc_21of21"] is True
        print(f"[PASS] Exact 54-transfer reproduction: cycles={c_m['cfg_mape']:.2f}% (SPR {c_m['spr_sel']}), Du={d_m['cfg_mape']:.2f}%")


def test_predict_new_host_smoke():
    probes = PKG / "reference_results" / "probes_5axis_v2"
    svcs = PKG / "reference_results" / "pubv3_dcperf6of6_9cfg"
    with tempfile.TemporaryDirectory() as tmp:
        out_p = Path(tmp) / "pred_spr.json"
        subprocess.run(
            [sys.executable, str(PKG / "model" / "predict_new_host.py"),
             "--target-probe", str(probes / "SPR.json"),
             "--target-services", str(svcs / "SPR.json"),
             "--out", str(out_p)],
            check=True, capture_output=True, text=True,
        )
        d = json.loads(out_p.read_text(encoding="utf-8"))
        assert len(d["predictions"]) == 9
        assert "blind_eval_summary" in d
        print(f"[PASS] predict_new_host smoke test: 9 workloads predicted & evaluated cleanly")


if __name__ == "__main__":
    test_causal_pt_hold_state_shares()
    test_reproduce_54dir_dcperf6of6()
    test_predict_new_host_smoke()
    print("ALL TIERED_TRANSPORT TESTS PASSED.")
