"""Core unified-diff parser and multi-factor AI PR risk scorer."""
import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple


TEST_PATH_RE = re.compile(r"(?:^|/)(?:tests?|__tests__|spec)/|(?:^|/)test_[^/]+\.py$|(?:\.test\.|\.spec\.)", re.I)
CRITICAL_PATH_RE = re.compile(
    r"(?:^|/)(?:auth|iam|security|rbac|crypto|secrets?|migrations?|terraform|\.github/workflows)/|Dockerfile|pyproject\.toml",
    re.I,
)
SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b")),
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9]{16,}\b")),
    ("PRIVATE_KEY_HEADER", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("HARDCODED_SECRET_ASSIGN", re.compile(r"(?i)\b(api_key|secret_key|password|auth_token)\s*=\s*['\"][^'\"]{8,}['\"]")),
)
ASSERTION_RE = re.compile(
    r"\b(assert\b|self\.assert|assertEqual|assertTrue|assertFalse|assertRaises|expect\(|should\.|pytest\.raises)",
)
SKIP_TEST_RE = re.compile(
    r"(@pytest\.mark\.skip|@unittest\.skip|\bxit\(|\bxdescribe\(|\.skip\()",
)


class DiffRiskError(ValueError):
    """Raised when diff input or risk policy thresholds are invalid."""


@dataclass(frozen=True)
class DiffRiskPolicy:
    """Configurable thresholds for AI PR risk scoring and merge gating."""

    block_score_threshold: int = 70
    review_score_threshold: int = 35
    min_test_to_code_ratio: float = 0.25
    prod_churn_requiring_tests: int = 15
    high_blast_file_threshold: int = 8


@dataclass(frozen=True)
class RiskFinding:
    """Single risk signal detected in an AI-generated PR diff."""

    code: str
    severity: str
    weight: int
    file_path: str
    message: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "code": self.code,
            "severity": self.severity,
            "weight": self.weight,
            "file_path": self.file_path,
            "message": self.message,
        }


@dataclass(frozen=True)
class DiffRiskReport:
    """Complete risk breakdown and merge gate verdict for an AI PR diff."""

    risk_score: int
    risk_level: str
    gate_decision: str  # "approve", "review", "block"
    files_changed: int
    directories_touched: int
    prod_lines_added: int
    test_lines_added: int
    test_to_code_ratio: Optional[float]
    deleted_assertions: int
    secrets_detected: int
    critical_files: Tuple[str, ...]
    findings: Tuple[RiskFinding, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "gate_decision": self.gate_decision,
            "files_changed": self.files_changed,
            "directories_touched": self.directories_touched,
            "prod_lines_added": self.prod_lines_added,
            "test_lines_added": self.test_lines_added,
            "test_to_code_ratio": self.test_to_code_ratio,
            "deleted_assertions": self.deleted_assertions,
            "secrets_detected": self.secrets_detected,
            "critical_files": list(self.critical_files),
            "findings": [f.to_dict() for f in self.findings],
        }


def _clean_path(raw: str) -> str:
    p = raw.strip().split("\t")[0]
    if p.startswith("a/") or p.startswith("b/"):
        return p[2:]
    return p


def score_pr_diff(
    diff_text: str,
    policy: Optional[DiffRiskPolicy] = None,
) -> DiffRiskReport:
    """Analyze a unified diff across blast radius, test ratio, secrets, and deleted assertions."""
    if not isinstance(diff_text, str) or not diff_text.strip():
        raise DiffRiskError("diff_text must be a non-empty unified diff string")
    cfg = policy or DiffRiskPolicy()

    current_file = ""
    files_seen: List[str] = []
    dirs_seen: Set[str] = set()
    critical_files: List[str] = []
    findings: List[RiskFinding] = []

    prod_added = 0
    test_added = 0
    deleted_asserts = 0
    secrets_count = 0

    for line in diff_text.splitlines():
        if line.startswith("--- "):
            continue
        if line.startswith("+++ "):
            cand = _clean_path(line[4:])
            if cand != "/dev/null":
                current_file = cand
                if current_file not in files_seen:
                    files_seen.append(current_file)
                    parent = current_file.rsplit("/", 1)[0] if "/" in current_file else "."
                    dirs_seen.add(parent)
                    if CRITICAL_PATH_RE.search(current_file):
                        critical_files.append(current_file)
                        findings.append(
                            RiskFinding(
                                code="CRITICAL_PATH_MODIFIED",
                                severity="medium",
                                weight=20,
                                file_path=current_file,
                                message=f"Security/infra-sensitive path modified: {current_file}",
                            )
                        )
            continue

        if not current_file:
            continue

        is_test = bool(TEST_PATH_RE.search(current_file))
        if line.startswith("+") and not line.startswith("+++"):
            body = line[1:]
            if body.strip():
                if is_test:
                    test_added += 1
                else:
                    prod_added += 1

            for sec_name, pat in SECRET_PATTERNS:
                if pat.search(body):
                    secrets_count += 1
                    findings.append(
                        RiskFinding(
                            code="SECRET_PATTERN_DETECTED",
                            severity="critical",
                            weight=50,
                            file_path=current_file,
                            message=f"Potential hardcoded secret ({sec_name}) added in {current_file}",
                        )
                    )
                    break

            if is_test and SKIP_TEST_RE.search(body):
                findings.append(
                    RiskFinding(
                        code="TEST_SKIP_MARKER_ADDED",
                        severity="high",
                        weight=25,
                        file_path=current_file,
                        message=f"Test skip decorator/marker added in {current_file}",
                    )
                )

        elif line.startswith("-") and not line.startswith("---"):
            body = line[1:]
            if is_test and ASSERTION_RE.search(body):
                deleted_asserts += 1

    if not files_seen:
        raise DiffRiskError("No valid '+++ <file>' unified diff headers found")

    if deleted_asserts > 0:
        findings.append(
            RiskFinding(
                code="DELETED_TEST_ASSERTIONS",
                severity="high",
                weight=min(40, 20 + 5 * (deleted_asserts - 1)),
                file_path="tests",
                message=f"{deleted_asserts} test assertion(s) removed in diff",
            )
        )

    if len(files_seen) >= cfg.high_blast_file_threshold or len(dirs_seen) >= 4:
        findings.append(
            RiskFinding(
                code="WIDE_BLAST_RADIUS",
                severity="medium",
                weight=18,
                file_path="*",
                message=f"Diff spans {len(files_seen)} files across {len(dirs_seen)} directories",
            )
        )

    ratio: Optional[float] = None
    if prod_added > 0:
        ratio = round(test_added / prod_added, 3)
        if prod_added >= cfg.prod_churn_requiring_tests and ratio < cfg.min_test_to_code_ratio:
            findings.append(
                RiskFinding(
                    code="LOW_TEST_TO_CODE_RATIO",
                    severity="medium",
                    weight=22,
                    file_path="*",
                    message=f"Test-to-code ratio {ratio:.2f} below {cfg.min_test_to_code_ratio:.2f} for {prod_added} prod lines added",
                )
            )

    score = min(100, sum(f.weight for f in findings))
    if score >= cfg.block_score_threshold or secrets_count > 0:
        gate = "block"
        level = "high"
    elif score >= cfg.review_score_threshold:
        gate = "review"
        level = "medium"
    else:
        gate = "approve"
        level = "low"

    return DiffRiskReport(
        risk_score=score,
        risk_level=level,
        gate_decision=gate,
        files_changed=len(files_seen),
        directories_touched=len(dirs_seen),
        prod_lines_added=prod_added,
        test_lines_added=test_added,
        test_to_code_ratio=ratio,
        deleted_assertions=deleted_asserts,
        secrets_detected=secrets_count,
        critical_files=tuple(critical_files),
        findings=tuple(findings),
    )
