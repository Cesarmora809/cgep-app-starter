package compliance.cmmc.dynamodb_encryption

import rego.v1

expected_key := "arn:aws:kms:us-east-1:111122223333:key/test-key"

plan_with(enabled, kms_key) := {
	"planned_values": {
		"root_module": {
			"resources": [
				{
					"address": "aws_dynamodb_table.intake",
					"values": {
						"server_side_encryption": [{
							"enabled": enabled,
							"kms_key_arn": kms_key,
						}],
					},
				},
				{
					"address": "aws_kms_key.cmk",
					"values": {
						"arn": expected_key,
					},
				},
			],
		},
	},
}

test_valid_cmk_encryption if {
	fixture := plan_with(true, expected_key)
	count(deny) == 0 with input as fixture
}

test_reject_disabled_encryption if {
	fixture := plan_with(false, expected_key)
	count(deny) == 1 with input as fixture
}

test_reject_wrong_kms_key if {
	fixture := plan_with(true, "incorrect-key")
	count(deny) == 1 with input as fixture
}

test_reject_missing_kms_key if {
	fixture := plan_with(true, null)
	count(deny) == 1 with input as fixture
}

test_reject_missing_encryption_configuration if {
	fixture := {
		"planned_values": {
			"root_module": {
				"resources": [
					{
						"address": "aws_dynamodb_table.intake",
						"values": {},
					},
					{
						"address": "aws_kms_key.cmk",
						"values": {
							"arn": expected_key,
						},
					},
				],
			},
		},
	}

	count(deny) == 1 with input as fixture
}
