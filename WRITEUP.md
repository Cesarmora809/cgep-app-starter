# Acme Health - GRC Engineering Capstone

## Primary Framework

CMMC Level 2 is the primary framework for this capstone,
supporting Acme Health's proposed federal pilot and
protection of controlled information.

SOC 2 Trust Services Criteria and the HIPAA Security Rule
are secondary mappings supporting enterprise customer
assurance and patient information protection.

This project demonstrates selected technical controls,
not full compliance with all three frameworks.

## System Scope

Acme Health Patient Intake API:
- Amazon API Gateway
- AWS Lambda
- Amazon DynamoDB
- Amazon S3
- Existing Amazon VPC

The starter was successfully deployed and smoke-tested
on November 30, 2026. Terraform created 21 resources
and the API returned status "received".

## Planned Control Coverage

| Gap | CMMC L2 | Planned Treatment |
|---|---|---|
| GAP-01 | SC.L2-3.13.11 | Terraform + Rego + OSCAL |
| GAP-02 | SC.L2-3.13.11 | Terraform + Rego + OSCAL |
| GAP-03 | SC.L2-3.13.8 | Terraform + Rego + OSCAL |
| GAP-04 | MP.L2-3.8.9 | Deferred |
| GAP-05 | SC.L2-3.13.1 | Terraform + Rego + OSCAL |
| GAP-06 | SI.L2-3.14.6 | Deferred |
| GAP-07 | AC.L2-3.1.5 | Terraform + Rego + OSCAL |
| GAP-08 | AU.L2-3.3.1 | Deferred |

Mappings are based on the official GAPS.md.
Final control identifiers and catalog references
will be verified before OSCAL implementation.
CMK encryption alone does not demonstrate full
satisfaction of FIPS-related requirements.

## Design Decisions

- Region: us-east-1.
- Object Lock: GOVERNANCE mode for sandbox flexibility.
- Account architecture: single AWS sandbox account.
- Deployment: automatic apply on merge to main.
- Networking: reuse the starter VPC.
- Scope: prioritize five material gaps with depth.
- Enable customer-managed KMS key rotation.
- Provision an encrypted, versioned evidence vault.
- Enable multi-region CloudTrail with log validation.

## Planned Repository Structure

- terraform/ - workload and governance baseline
- policies/ - Rego policies and unit tests
- scripts/ - evidence and policy gate scripts
- .github/workflows/grc-gate.yml - CI/CD pipeline
- oscal/components/ - component definition
- oscal/profiles/ - selected control profile
- WRITEUP.md - design decisions and control coverage
- README.md - grader verification instructions

## Planned Evidence Pipeline

Terraform Plan -> Conftest Policy Check ->
Apply on Main -> Cosign Sign -> S3 Evidence Vault

## Verification Criteria

- Five or more tested Rego policies.
- One successful merged pull request.
- One blocked noncompliant pull request.
- Successful Cosign signature verification.
- Matching SHA-256 checksum.
- Active Object Lock retention.
- Successful OSCAL validation using Trestle.

## Trade-offs and Remaining Work

Deferred gaps will be documented honestly.
Implementation decisions, evidence references and
remaining limitations will be updated as the
capstone progresses.
