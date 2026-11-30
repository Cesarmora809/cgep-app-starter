# METADATA
# title: GAP-01 - S3 customer-managed encryption
# custom:
#   framework: cmmc-level-2
#   controls:
#     - "SC.L2-3.13.11"
#   severity: high
#   remediation: Configure SSE-KMS using the customer-managed KMS key.

package compliance.cmmc.s3_encryption

import rego.v1

compliant if {
	resources := input.planned_values.root_module.resources

	some bucket in resources
	bucket.address == "aws_s3_bucket.uploads"

	some encryption in resources
	encryption.address == "aws_s3_bucket_server_side_encryption_configuration.uploads"
	encryption.values.bucket == bucket.values.bucket

	some key in resources
	key.address == "aws_kms_key.cmk"

	is_string(key.values.arn)
	key.values.arn != ""

	some rule in encryption.values.rule
	some config in rule.apply_server_side_encryption_by_default

	config.sse_algorithm == "aws:kms"
	config.kms_master_key_id == key.values.arn
}

deny contains msg if {
	not compliant

	msg := "SC.L2-3.13.11 / GAP-01: S3 uploads must use SSE-KMS with the designated customer-managed KMS key."
}
