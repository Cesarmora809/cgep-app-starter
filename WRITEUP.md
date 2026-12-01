# Acme Health - GRC Engineering Capstone

CMMC Level 2 is the primary framework for this capstone because Acme Health is pursuing a federal pilot that may involve controlled unclassified information (CUI). Establishing preventive technical controls and verifiable evidence supports that objective. SOC 2 Trust Services Criteria and the HIPAA Security Rule are secondary mappings, not independent compliance claims.

## 1. Design Decisions

The objective was to govern the existing Patient Intake API without replacing the application or creating unnecessary infrastructure.

The starter was deployed and smoke-tested on November 30, 2026. Terraform created 21 resources and the application returned status "received". Only synthetic test data was used.

### Terraform

Terraform provides a reproducible security baseline. Customer-managed KMS encryption, private Lambda placement, secure transport, restricted IAM permissions and CloudTrail logging are defined as infrastructure code rather than relying on manual console configuration.

The existing VPC was retained. S3 and DynamoDB gateway endpoints provide private connectivity without requiring a NAT gateway.

### Policy as Code

OPA and Conftest enforce five security policies mapped to the declared primary framework. Evaluating proposed changes before deployment prevents known security regressions and gives developers actionable feedback.

All 27 Rego unit tests passed.

### GitHub Actions and OIDC

One workflow integrates Terraform Plan, Policy Check, Apply, Sign and Upload.

Separate AWS IAM roles distinguish pull request planning from deployment on main. GitHub OIDC provides temporary AWS credentials without storing permanent AWS access keys in GitHub.

Branch protection requires the grc-gate status check and applies to administrators.

### Evidence Management

Cosign provides keyless signing and SHA-256 supports independent integrity verification. Evidence manifests record the evaluated commit, timestamp and artifact hashes.

The evidence vault uses customer-managed KMS encryption, S3 versioning and Object Lock in GOVERNANCE mode with 90-day retention.

The private vault prevents public exposure of Terraform plans and state.

### OSCAL

OSCAL connects control requirements to implementation statements, Terraform addresses, Rego policies and verified evidence.

A scoped, project-authored OSCAL catalog represents four CMMC Level 2 requirements derived from NIST SP 800-171 Revision 2. It preserves the identifiers used by the course's framework mapping.

The catalog is not an official NIST-issued OSCAL catalog. The course primer references Revision 3, but this project retains Revision 2 identifiers for CMMC Level 2 alignment.

All four requirements are documented as partial technical implementations.

## 2. Control Coverage

| Gap | CMMC Level 2 | Implementation | SOC 2 | HIPAA |
|---|---|---|---|---|
| GAP-01 | SC.L2-3.13.11 | S3 customer-managed KMS encryption | CC6.1 | 164.312(a)(2)(iv) |
| GAP-02 | SC.L2-3.13.11 | DynamoDB customer-managed KMS encryption | CC6.1 | 164.312(a)(2)(iv) |
| GAP-03 | SC.L2-3.13.8 | S3 TLS enforcement | CC6.7 | 164.312(e)(1) |
| GAP-05 | SC.L2-3.13.1 | Lambda private VPC placement | CC6.6 | 164.312(e)(1) |
| GAP-07 | AC.L2-3.1.5 | Restricted application IAM permissions | CC6.3 | 164.312(a)(1) |

Five named gaps were addressed through Terraform and five tested Rego policies.

Additional supporting controls include KMS rotation, a dedicated CloudTrail logging bucket, multi-region management-event logging with log-file validation, and protected evidence storage.

These configurations support selected technical requirements. Customer-managed encryption alone does not demonstrate FIPS-validated operation, and the project does not establish full CMMC, HIPAA or SOC 2 compliance.

### Demonstrated Control Effectiveness

| Demonstration | Result | GitHub Actions run |
|---|---|---|
| Green PR #1 | Policy gate passed and PR merged | 46768556215 |
| Main deployment | Automated apply, sign and upload passed | 46769096914 |
| Red PR #2 | Policy gate failed and merge blocked | 46769353179 |

The negative test intentionally proposed replacing S3 customer-managed encryption with AES256 SSE-S3.

Conftest rejected the proposal under SC.L2-3.13.11 / GAP-01. Terraform Apply was skipped, and the failure evidence was signed and stored in the vault.

A subsequent AWS configuration check confirmed that live S3 encryption still used the designated customer-managed KMS key.

All three evidence bundles independently passed signature verification, SHA-256 verification, manifest verification and Object Lock retention checks.

## 3. Trade-offs

### Single AWS account

A single sandbox account in us-east-1 limits administrative complexity. A separate evidence account would provide stronger isolation.

### GOVERNANCE retention

GOVERNANCE mode provides retention protection while preserving controlled administrative flexibility in a training environment. Authorized principals with bypass permissions can override governance retention. It is not equivalent to COMPLIANCE mode.

### Automated deployment

Apply runs automatically after a compliant change reaches main. This minimizes manual friction while requiring a successful policy gate.

Independent human approval is not required for this individual capstone. An enterprise implementation should establish separation of duties.

### Restricted scope

Five gaps were prioritized for depth and integration instead of superficial coverage of all eight gaps.

The IAM policy checks application inline permissions rather than every effective permission. AWS-managed Lambda VPC execution permissions require additional review.

The deployment role permits selected changes to existing resources rather than unrestricted infrastructure administration.

The policy suite deliberately fails closed when required values cannot be evaluated.

## 4. What I Would Do With Another Sprint

- Remediate the remaining three starter gaps.
- Expand effective IAM permission analysis.
- Verify FIPS cryptographic operation and applicable endpoints.
- Add broader network and runtime control validation.
- Separate the evidence vault into a dedicated AWS account.
- Introduce independent deployment approval and stronger workflow supply-chain protections.
- Update GitHub Actions dependencies flagged by the Node.js deprecation warning.

## 5. What I Did Not Get To

| Gap | Remaining exposure | Treatment |
|---|---|---|
| GAP-04 | Upload recovery and versioning limitations | Deferred |
| GAP-06 | Lambda resilience and monitoring limitations | Deferred |
| GAP-08 | API Gateway logging, throttling and WAF limitations | Deferred |

CloudTrail management-event logging does not close the API Gateway logging gap.

The project does not assess every CMMC requirement or demonstrate organizational compliance, operational maturity over time, or certification readiness.

## Conclusion

The capstone demonstrates an integrated preventive compliance pipeline with independently verifiable evidence.

A proposed noncompliant infrastructure change was detected before deployment, blocked from merging and preserved as signed audit evidence.

The result is a repeatable technical control enforcement process rather than a point-in-time compliance report.
