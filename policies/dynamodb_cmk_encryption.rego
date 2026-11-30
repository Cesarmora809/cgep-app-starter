# METADATA
# title: GAP-02 - DynamoDB customer-managed encryption
# custom:
#   framework: cmmc-level-2
#   controls:
#     - "SC.L2-3.13.11"
#   severity: high
#   remediation: Enable DynamoDB server-side encryption using the designated customer-managed KMS key.

package compliance.cmmc.dynamodb_encryption

import rego.v1

compliant if {
	resources := input.planned_values.root_module.resources

	some table in resources
	table.address == "aws_dynamodb_table.intake"

	some key in resources
	key.address == "aws_kms_key.cmk"

	is_string(key.values.arn)
	key.values.arn != ""

	some encryption in table.values.server_side_encryption

	encryption.enabled == true
	encryption.kms_key_arn == key.values.arn
}

deny contains msg if {
	not compliant

	msg := "SC.L2-3.13.11 / GAP-02: DynamoDB intake table must use server-side encryption with the designated customer-managed KMS key."
}
