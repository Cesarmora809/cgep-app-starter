# Acme Health - Continuous Compliance Pipeline

CGE-P GRC Engineering Capstone

**Primary framework:** CMMC Level 2

**Secondary mappings:** SOC 2 TSC and HIPAA Security Rule

## Project Overview

An automated GRC engineering solution that governs the original Acme Health Patient Intake API through preventive security controls, continuous compliance enforcement and independently verifiable audit evidence.

## Architecture

Terraform Plan → OPA and Conftest → Protected Merge → Terraform Apply → Cosign Signing → S3 Object Lock → OSCAL Evidence Traceability

## Technology Stack

| Tool | Purpose |
|---|---|
| Terraform | Infrastructure as Code |
| AWS KMS | Customer-managed encryption |
| AWS CloudTrail | Management-event logging |
| AWS IAM and OIDC | Temporary authentication |
| OPA and Rego | Policy as Code |
| Conftest | Preventive policy enforcement |
| GitHub Actions | Automated compliance pipeline |
| Cosign | Keyless evidence signing |
| SHA-256 | Evidence integrity |
| S3 Object Lock | Evidence retention |
| OSCAL | Machine-readable control documentation |
| Compliance Trestle | OSCAL validation |

## Implementation Results

- Five security gaps addressed.
- Four CMMC Level 2 requirements partially implemented.
- Five Rego policies with 27 passing unit tests.
- Successful automated Terraform deployment.
- Deliberately noncompliant pull request blocked.
- Three independently verified signed evidence bundles.
- Validated OSCAL catalog, component and profile.

## Deliverables

| Deliverable | Location |
|---|---|
| Infrastructure | terraform/ |
| Policies and tests | policies/ |
| Compliance pipeline | .github/workflows/grc-gate.yml |
| Evidence scripts | scripts/ |
| OSCAL catalog | oscal/catalogs/cmmc-level2.json |
| OSCAL component | oscal/components/acme-health-intake.json |
| OSCAL profile | oscal/profiles/cge-p-minimum.json |
| Validation reports | evidence/capstone-oscal/ |
| Design decisions | WRITEUP.md |

## Grader Verification

### Policy Testing

Run: `opa test ./policies`

Expected: PASS 27/27.

### Pull Request Demonstrations

- [Green PR #1 - Passed and merged](https://github.com/Cesarmora809/cgep-app-starter/pull/1)
- [Red PR #2 - Failed and blocked](https://github.com/Cesarmora809/cgep-app-starter/pull/2)

### Pipeline Executions

- [Green PR pipeline](https://github.com/Cesarmora809/cgep-app-starter/actions/runs/46768556215)
- [Main deployment](https://github.com/Cesarmora809/cgep-app-starter/actions/runs/46769096914)
- [Negative control test](https://github.com/Cesarmora809/cgep-app-starter/actions/runs/46769353179)

### Signed Evidence Verification

Requires AWS CLI, Python 3, Cosign, Bash and authorized read access to the private evidence vault and KMS key.

Evidence vault: acme-health-intake-evidence-81392a4e

AWS region: us-east-1

Run the following commands using an authorized AWS profile:

- `bash scripts/verify-evidence.sh 46768556215 1`
- `bash scripts/verify-evidence.sh 46769096914 1`
- `bash scripts/verify-evidence.sh 46769353179 1`

Expected: Verified OK and CHAIN INTACT.

The evidence vault is intentionally private. Authorized grader access must be arranged before independent retrieval.

### OSCAL Verification

Start with oscal/components/acme-health-intake.json.

Follow the control requirements to their catalog, Terraform addresses, Rego policies and signed evidence links.

Validated using Compliance Trestle 5.2.1 and OSCAL 1.2.1.

## Scope and Limitations

This project demonstrates selected technical implementations supporting CMMC Level 2, not full certification or regulatory compliance.

The scoped OSCAL catalog is project-authored and derived from NIST SP 800-171 Revision 2.

Only synthetic application data was used.

See WRITEUP.md for design reasoning, trade-offs and deferred gaps.

## License

MIT. Original starter provided by GRC Engineering Club.
