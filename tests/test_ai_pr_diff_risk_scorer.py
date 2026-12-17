"""Unit tests for ai-pr-diff-risk-scorer."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from ai_pr_diff_risk_scorer import DiffRiskError, DiffRiskPolicy, score_pr_diff
from ai_pr_diff_risk_scorer.cli import main as cli_main


class TestAiPrDiffRiskScorer(unittest.TestCase):
    def test_clean_well_tested_pr_approves(self) -> None:
        diff = (
            "--- a/src/math_utils.py\n"
            "+++ b/src/math_utils.py\n"
            "@@ -1,1 +1,3 @@\n"
            "+def clamp(v, lo, hi):\n"
            "+    return max(lo, min(hi, v))\n"
            "--- a/tests/test_math_utils.py\n"
            "+++ b/tests/test_math_utils.py\n"
            "@@ -1,1 +1,3 @@\n"
            "+def test_clamp():\n"
            "+    assert clamp(15, 0, 10) == 10\n"
        )
        rep = score_pr_diff(diff)
        self.assertEqual(rep.gate_decision, "approve")
        self.assertEqual(rep.risk_level, "low")
        self.assertEqual(rep.test_to_code_ratio, 1.0)

    def test_blocks_hardcoded_secret_and_deleted_assertions(self) -> None:
        diff = (
            "--- a/src/auth/api.py\n"
            "+++ b/src/auth/api.py\n"
            "+AWS_KEY = 'AKIA1234567890ABCDEF'\n"
            "--- a/tests/test_api.py\n"
            "+++ b/tests/test_api.py\n"
            "-    assert resp.status == 200\n"
            "+    @pytest.mark.skip(reason='flaky')\n"
        )
        rep = score_pr_diff(diff)
        self.assertEqual(rep.gate_decision, "block")
        self.assertEqual(rep.secrets_detected, 1)
        self.assertEqual(rep.deleted_assertions, 1)
        codes = {f.code for f in rep.findings}
        self.assertIn("CRITICAL_PATH_MODIFIED", codes)
        self.assertIn("SECRET_PATTERN_DETECTED", codes)
        self.assertIn("DELETED_TEST_ASSERTIONS", codes)
        self.assertIn("TEST_SKIP_MARKER_ADDED", codes)

    def test_low_test_to_code_ratio_and_wide_blast_radius(self) -> None:
        parts = []
        for i in range(5):
            parts.append(f"--- a/d{i}/f{i}.py\n+++ b/d{i}/f{i}.py\n")
            for j in range(4):
                parts.append(f"+line_{i}_{j} = {j}\n")
        rep = score_pr_diff("".join(parts), DiffRiskPolicy(high_blast_file_threshold=5))
        codes = {f.code for f in rep.findings}
        self.assertIn("WIDE_BLAST_RADIUS", codes)
        self.assertIn("LOW_TEST_TO_CODE_RATIO", codes)
        self.assertEqual(rep.gate_decision, "review")

    def test_empty_or_headerless_diff_raises(self) -> None:
        with self.assertRaises(DiffRiskError):
            score_pr_diff("")
        with self.assertRaises(DiffRiskError):
            score_pr_diff("just some plain text without headers")

    def test_private_key_and_custom_policy_thresholds(self) -> None:
        diff = (
            "--- a/config/cert.pem\n"
            "+++ b/config/cert.pem\n"
            "+-----BEGIN RSA PRIVATE KEY-----\n"
        )
        rep = score_pr_diff(diff, DiffRiskPolicy(block_score_threshold=90))
        self.assertEqual(rep.secrets_detected, 1)
        self.assertEqual(rep.gate_decision, "block")

    def test_cli_missing_file_returns_nonzero(self) -> None:
        rc = cli_main(["--input", "/nonexistent/path/to/pr.diff"])
        self.assertEqual(rc, 1)

    def test_cli_demo_blocks_and_input_approves(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 1)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["gate_decision"], "block")

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "ok.diff"
            p.write_text("--- a/src/util.py\n+++ b/src/util.py\n+x = 1\n", encoding="utf-8")
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertEqual(json.loads(buf2.getvalue())["gate_decision"], "approve")
