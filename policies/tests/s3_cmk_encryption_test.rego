package compliance.cmmc.s3_encryption

import rego.v1

expected_key := "arn:aws:kms:us-east-1:111122223333:key/test-key"

plan_with(algorithm, kms_key) := {
	"planned_values": {
		"root_module": {
			"resources": [
				{
					"address": "aws_s3_bucket.uploads",
					"values": {
						"bucket": "test-uploads",
					},
				},
				{
					"address": "aws_kms_key.cmk",
					"values": {
						"arn": expected_key,
					},
				},
				{
					"address": "aws_s3_bucket_server_side_encryption_configuration.uploads",
					"values": {
						"bucket": "test-uploads",
						"rule": [{
							"apply_server_side_encryption_by_default": [{
								"sse_algorithm": algorithm,
								"kms_master_key_id": kms_key,
							}],
						}],
					},
				},
			],
		},
	},
}

test_valid_cmk_encryption if {
	fixture := plan_with("aws:kms", expected_key)
	count(deny) == 0 with input as fixture
}

test_reject_sse_s3 if {
	fixture := plan_with("AES256", "")
	count(deny) == 1 with input as fixture
}

test_reject_wrong_kms_key if {
	fixture := plan_with("aws:kms", "incorrect-key")
	count(deny) == 1 with input as fixture
}

test_reject_missing_kms_key if {
	fixture := plan_with("aws:kms", null)
	count(deny) == 1 with input as fixture
}

test_reject_missing_encryption_configuration if {
	fixture := {
		"planned_values": {
			"root_module": {
				"resources": [],
			},
		},
	}

	count(deny) == 1 with input as fixture
}
