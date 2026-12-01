# METADATA
# title: GAP-07 - IAM least privilege
# custom:
#   framework: cmmc-level-2
#   controls:
#     - "AC.L2-3.1.5"
#   severity: high
#   remediation: Restrict Lambda permissions to required workload actions, resources and KMS conditions.

package compliance.cmmc.iam_least_privilege

import rego.v1

resource_at(address) := resource if {
	some resource in input.planned_values.root_module.resources
	resource.address == address
}

as_set(value) := {value} if {
	is_string(value)
}

as_set(value) := {item | some item in value} if {
	is_array(value)
	every item in value {
		is_string(item)
	}
}

statement_matches(actual, expected) if {
	as_set(actual.Action) == as_set(expected.Action)
	as_set(actual.Resource) == as_set(expected.Resource)

	object.remove(actual, ["Sid", "Action", "Resource"]) == object.remove(expected, ["Action", "Resource"])
}

compliant if {
	policy := resource_at("aws_iam_role_policy.lambda_inline")
	role := resource_at("aws_iam_role.lambda")
	table := resource_at("aws_dynamodb_table.intake")
	bucket := resource_at("aws_s3_bucket.uploads")
	key := resource_at("aws_kms_key.cmk")

	policy.values.role == role.values.name

	is_string(table.values.arn)
	is_string(bucket.values.arn)
	is_string(key.values.arn)

	region := split(key.values.arn, ":")[3]

	document := json.unmarshal(policy.values.policy)
	document.Version == "2012-10-17"

	expected := [
		{
			"Effect": "Allow",
			"Action": "dynamodb:PutItem",
			"Resource": table.values.arn,
		},
		{
			"Effect": "Allow",
			"Action": "s3:PutObject",
			"Resource": sprintf("%s/uploads/*", [bucket.values.arn]),
		},
		{
			"Effect": "Allow",
			"Action": [
				"kms:GenerateDataKey",
				"kms:Decrypt",
				"kms:DescribeKey",
			],
			"Resource": key.values.arn,
			"Condition": {
				"StringEquals": {
					"kms:ViaService": [
						sprintf("s3.%s.amazonaws.com", [region]),
						sprintf("dynamodb.%s.amazonaws.com", [region]),
					],
				},
			},
		},
	]

	count(document.Statement) == count(expected)

	every required in expected {
		some actual in document.Statement
		statement_matches(actual, required)
	}
}

deny contains msg if {
	not compliant

	msg := "AC.L2-3.1.5 / GAP-07: Lambda IAM permissions must be restricted to approved DynamoDB, S3 and KMS actions and resources."
}
