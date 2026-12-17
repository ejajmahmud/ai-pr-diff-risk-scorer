"""CLI entrypoint for ai-pr-diff-risk-scorer."""
import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .core import DiffRiskError, DiffRiskPolicy, score_pr_diff


def _demo_diff() -> str:
    return (
        "--- a/src/auth/session.py\n"
        "+++ b/src/auth/session.py\n"
        "@@ -1,3 +1,5 @@\n"
        " def create_session(user):\n"
        "+    fallback_token = \"ghp_1234567890abcdefghij\"\n"
        "+    return fallback_token\n"
        "--- a/tests/test_session.py\n"
        "+++ b/tests/test_session.py\n"
        "@@ -1,3 +1,2 @@\n"
        " def test_session_expiry():\n"
        "-    assert verify_expiry(sess) is True\n"
        "+    pass\n"
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ai-pr-diff-risk-scorer",
        description="Score AI-generated PR unified diffs for blast radius, secrets, and deleted assertions.",
    )
    parser.add_argument("--demo", action="store_true", help="Score built-in high-risk AI PR diff demo")
    parser.add_argument("--input", type=str, help="Path to unified diff (.patch/.diff) file")
    parser.add_argument("--block-threshold", type=int, default=70, help="Risk score threshold to block")
    args = parser.parse_args(argv)

    try:
        if args.demo:
            diff_text = _demo_diff()
        elif args.input:
            diff_text = Path(args.input).read_text(encoding="utf-8")
        else:
            parser.error("Provide --input <pr.diff> or --demo")
            return 2
        policy = DiffRiskPolicy(block_score_threshold=args.block_threshold)
        report = score_pr_diff(diff_text, policy=policy)
    except (OSError, ValueError, DiffRiskError) as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(report.to_dict(), indent=2))
    return 0 if report.gate_decision != "block" else 1


if __name__ == "__main__":
    raise SystemExit(main())
