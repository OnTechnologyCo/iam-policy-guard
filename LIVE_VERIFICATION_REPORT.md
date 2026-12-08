# Live Market & Spec Verification Report — AWS IAM Policy Least-Privilege Auditor (`iam-policy-guard`)

- **Cycle:** 107 (Odd Cycle — New Unexplored Domain #52)
- **Domain Slug:** `aws-iam-policy-least-privilege-auditor`
- **Verified Date:** 2026-12-09 (KST)
- **Target Product:** `iam-policy-guard` — Zero-dependency Python CLI + 100% client-side browser auditor for AWS IAM JSON Policies (Identity, Resource, S3/KMS, and Trust policies).

## 1. Built-In Browser Live Verification Sources
1. `https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements.html`
   - Verified Title: `IAM JSON policy element reference - AWS Identity and Access Management`
   - Confirmed official JSON policy grammar elements (`Version`, `Statement`, `Sid`, `Effect`, `Principal`, `Action`/`NotAction`, `Resource`/`NotResource`, `Condition`).
2. `https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html`
   - Verified Title: `Security best practices in IAM - AWS Identity and Access Management`
   - Confirmed least-privilege enforcement, temporary credentials/federation, permission boundaries, and condition guardrails.

## 2. Market Demand & Differentiation
- **Problem:** Cloud engineering and DevSecOps teams routinely review raw IAM JSON policies in PRs, S3/KMS consoles, and CI/CD pipelines. Existing scanners either require heavy cloud API credentials (IAM Access Analyzer, Prowler) or only target Terraform HCL.
- **Solution:** A zero-upload, 100% browser-local web auditor + zero-dependency Python 3 CLI that immediately flags `IAM-001` through `IAM-008` (legacy policy versions, wildcard actions/resources, `iam:PassRole` & policy-mutation privilege escalation vectors, unconditioned `Principal: "*"`, `NotAction`/`NotResource` bypasses, missing `Sid`, and missing `Condition` guardrails on sensitive data/security actions).

## 3. Monetization & Distribution Path (Zero-Cost AI-Autonomous)
- Free public GitHub repository + GitHub Pages zero-upload web studio + GitHub Release ZIP (`v1.0.0`) for organic DevSecOps search traffic and CI/CD adoption.
- Cross-linked with OnTechnologyCo's cloud-native & security auditor suite (`terrasec-finops-guard`, `sbom-cra-guard`, `jwt-oauth21-guard`, `asyncapi3-guard`).
