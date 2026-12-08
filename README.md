# IAM Policy Guard

Zero-dependency **AWS IAM JSON Least-Privilege & Privilege Escalation Auditor** — available as both a **100% client-side web studio** and a **Python 3 CLI** for CI/CD gates.

- **Live Web Auditor (100% client-side, zero upload):** https://ontechnologyco.github.io/iam-policy-guard/
- **GitHub Release (`v1.0.0`):** https://github.com/OnTechnologyCo/iam-policy-guard/releases/tag/v1.0.0

## 8 Built-In Rules (`IAM-001` – `IAM-008`)

| Rule ID | Severity | Category | What It Checks |
| :--- | :--- | :--- | :--- |
| `IAM-001` | MEDIUM | Policy Version Standard | Enforces `"Version": "2012-10-17"` (flags legacy `2008-10-17` or missing) |
| `IAM-002` | CRITICAL | Wildcard Action Admin | Flags `Allow` with `*`, `*:*`, or full service wildcards (`iam:*`, `s3:*`, `kms:*`, etc.) |
| `IAM-003` | HIGH | Wildcard Resource Scope | Flags `Allow` with `Resource: "*"` lacking restricting `Condition` keys |
| `IAM-004` | CRITICAL | Privilege Escalation Vector | Flags unconstrained `iam:PassRole`, `iam:CreatePolicyVersion`, `iam:AttachRolePolicy`, `iam:UpdateAssumeRolePolicy`, `iam:CreateAccessKey`, etc. |
| `IAM-005` | CRITICAL | Public Wildcard Principal | Flags `Allow` with `Principal: "*"` or `Principal.AWS: "*"` lacking restricting `Condition` |
| `IAM-006` | HIGH | NotAction/NotResource Bypass | Flags `Effect: "Allow"` combined with `NotAction` or `NotResource` |
| `IAM-007` | MEDIUM | Statement Traceability | Flags statements missing a descriptive `Sid` identifier |
| `IAM-008` | MEDIUM | Missing Condition Guardrails | Flags sensitive actions (`s3:GetObject`, `kms:Decrypt`, `secretsmanager:GetSecretValue`, `sts:AssumeRole`) lacking `Condition` guardrails |

## Quick Start (CLI)

Requires Python 3.9+ (zero external dependencies):

```bash
python cli/iam_policy_guard.py samples/hardened_iam_policy.json
python cli/iam_policy_guard.py samples/vulnerable_iam_policy.json --json
python cli/iam_policy_guard.py path/to/policy.json --min-score 85
```

Exit codes: `0` if score >= `--min-score`, `1` if below threshold, `2` if file not found.

## Run Unit Tests

```bash
python -m unittest discover -v
```

## License

MIT — see [LICENSE](LICENSE).
