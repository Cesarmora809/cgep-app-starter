package compliance.cmmc.iam_least_privilege

import rego.v1

table_arn := "arn:aws:dynamodb:us-east-1:111122223333:table/test-intake"

bucket_arn := "arn:aws:s3:::test-uploads"

key_arn := "arn:aws:kms:us-east-1:111122223333:key/test-key"

valid_statements := [
	{
		"Effect": "Allow",
		"Action": "dynamodb:PutItem",
		"Resource": table_arn,
	},
	{
		"Effect": "Allow",
		"Action": "s3:PutObject",
		"Resource": sprintf("%s/uploads/*", [bucket_arn]),
	},
	{
		"Effect": "Allow",
		"Action": [
			"kms:GenerateDataKey",
			"kms:Decrypt",
			"kms:DescribeKey",
		],
		"Resource": key_arn,
		"Condition": {
			"StringEquals": {
				"kms:ViaService": [
					"s3.us-east-1.amazonaws.com",
					"dynamodb.us-east-1.amazonaws.com",
				],
			},
		},
	},
]

plan_with(statements) := {
	"planned_values": {
		"root_module": {
			"resources": [
				{
					"address": "aws_iam_role_policy.lambda_inline",
					"values": {
						"role": "test-lambda-role",
						"policy": json.marshal({
							"Version": "2012-10-17",
							"Statement": statements,
						}),
					},
				},
				{
					"address": "aws_iam_role.lambda",
					"values": {
						"name": "test-lambda-role",
					},
				},
				{
					"address": "aws_dynamodb_table.intake",
					"values": {
						"arn": table_arn,
					},
				},
				{
					"address": "aws_s3_bucket.uploads",
					"values": {
						"arn": bucket_arn,
					},
				},
				{
					"address": "aws_kms_key.cmk",
					"values": {
						"arn": key_arn,
					},
				},
			],
		},
	},
}

test_valid_least_privilege if {
	fixture := plan_with(valid_statements)
	count(deny) == 0 with input as fixture
}

test_reject_dynamodb_wildcard if {
	statements := [
		object.union(valid_statements[0], {
			"Action": "dynamodb:*",
		}),
		valid_statements[1],
		valid_statements[2],
	]

	fixture := plan_with(statements)
	count(deny) == 1 with input as fixture
}

test_reject_s3_wildcard if {
	statements := [
		valid_statements[0],
		object.union(valid_statements[1], {
			"Action": "s3:*",
		}),
		valid_statements[2],
	]

	fixture := plan_with(statements)
	count(deny) == 1 with input as fixture
}

test_reject_unrestricted_resource if {
	statements := [
		object.union(valid_statements[0], {
			"Resource": "*",
		}),
		valid_statements[1],
		valid_statements[2],
	]

	fixture := plan_with(statements)
	count(deny) == 1 with input as fixture
}

test_reject_unrestricted_kms if {
	statements := [
		valid_statements[0],
		valid_statements[1],
		object.remove(valid_statements[2], ["Condition"]),
	]

	fixture := plan_with(statements)
	count(deny) == 1 with input as fixture
}

test_reject_additional_permissions if {
	statements := array.concat(valid_statements, [{
		"Effect": "Allow",
		"Action": "s3:DeleteObject",
		"Resource": "*",
	}])

	fixture := plan_with(statements)
	count(deny) == 1 with input as fixture
}

test_reject_missing_policy if {
	fixture := {
		"planned_values": {
			"root_module": {
				"resources": [],
			},
		},
	}

	count(deny) == 1 with input as fixture
}
