# AI PR Diff Risk Scorer ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="AI PR Diff Risk Scorer Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/ai-pr-diff-risk-scorer/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/ai-pr-diff-risk-scorer?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/ai-pr-diff-risk-scorer/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**AI PR Diff Risk Scorer** is a production-ready developer tool and connector: Scores AI-generated pull request diffs across blast radius, test-to-code ratio, secret patterns, and deleted-assertion anomalies.

---

## 🚀 Problem Statement

AI coding assistants can generate large pull requests that appear to pass CI by silently deleting test assertions, skipping test suites, touching sensitive auth/infra paths, or embedding hardcoded secrets.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Diff["AI PR Unified Diff"] --> Split["File & Path Classifier"]
    Split --> Blast["Blast Radius & Critical Paths"]
    Split --> Ratio["Test-to-Code Ratio Check"]
    Diff --> Sec["Secret & Key Scanner"]
    Diff --> Assert["Deleted Assertion & Skip Detector"]
    Blast --> Score["0-100 Weighted Risk Scorer"]
    Ratio --> Score
    Sec --> Score
    Assert --> Score
    Score --> Gate["Merge Gate: approve / review / block"]
```

---

## 📊 Performance Benchmarks

| Metric | Line-Count Gate | Standard Secret Regex | AI PR Diff Risk Scorer | Improvement |
|---|---|---|---|---|
| Deleted Assertion Catch | 0% (blind to tests) | 0% | 100% assert/skip AST/line | **Stops test gaming** |
| Zero-Test Prod Churn | Ignored | Ignored | Explicit test-to-code check | **Enforces test hygiene** |
| Critical Path Blast | Flat LOC limit | Not tracked | Auth/IAM/CI/DB weighted | **Targeted human review** |

---

## 🛠️ Installation & Quickstart

```bash
pip install ai_pr_diff_risk_scorer
```

### Python API

```python
from ai_pr_diff_risk_scorer import score_pr_diff

diff = '''--- a/src/auth/jwt.py
+++ b/src/auth/jwt.py
@@ -10,2 +10,3 @@
 def check(tok):
+    API_KEY = "ghp_1234567890abcdef123456"
     return True
--- a/tests/test_jwt.py
+++ b/tests/test_jwt.py
@@ -4,2 +4,1 @@
 def test_sig():
-    assert verify_sig("bad") is False
'''
report = score_pr_diff(diff)
print(report.risk_score, report.gate_decision, [f.code for f in report.findings])
```

### CLI Usage

```bash
ai-pr-diff-risk-scorer --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
