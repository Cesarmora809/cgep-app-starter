# METADATA
# title: GAP-03 - S3 TLS enforcement
# custom:
#   framework: cmmc-level-2
#   controls:
#     - "SC.L2-3.13.8"
#   severity: high
#   remediation: Add an explicit bucket policy denying insecure transport.

package compliance.cmmc.s3_tls

import rego.v1

compliant if {
	resources := input.planned_values.root_module.resources

	some bucket in resources
	bucket.address == "aws_s3_bucket.uploads"

	some policy in resources
	policy.address == "aws_s3_bucket_policy.uploads_tls"
	policy.values.bucket == bucket.values.bucket

	document := json.unmarshal(policy.values.policy)

	some statement in document.Statement

	statement.Effect == "Deny"
	statement.Principal == "*"
	statement.Action == "s3:*"

	bucket.values.arn in statement.Resource
	sprintf("%s/*", [bucket.values.arn]) in statement.Resource

	statement.Condition == {
		"Bool": {
			"aws:SecureTransport": "false",
		},
	}
}

deny contains msg if {
	not compliant

	msg := "SC.L2-3.13.8 / GAP-03: S3 uploads must explicitly deny insecure transport for the bucket and its objects."
}
