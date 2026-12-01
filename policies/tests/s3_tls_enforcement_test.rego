package compliance.cmmc.s3_tls

import rego.v1

bucket_arn := "arn:aws:s3:::test-uploads"

plan_with(effect, secure_transport, resource_arns) := {
	"planned_values": {
		"root_module": {
			"resources": [
				{
					"address": "aws_s3_bucket.uploads",
					"values": {
						"bucket": "test-uploads",
						"arn": bucket_arn,
					},
				},
				{
					"address": "aws_s3_bucket_policy.uploads_tls",
					"values": {
						"bucket": "test-uploads",
						"policy": json.marshal({
							"Version": "2012-10-17",
							"Statement": [{
								"Effect": effect,
								"Principal": "*",
								"Action": "s3:*",
								"Resource": resource_arns,
								"Condition": {
									"Bool": {
										"aws:SecureTransport": secure_transport,
									},
								},
							}],
						}),
					},
				},
			],
		},
	},
}

test_valid_tls_enforcement if {
	fixture := plan_with(
		"Deny",
		"false",
		[bucket_arn, sprintf("%s/*", [bucket_arn])],
	)

	count(deny) == 0 with input as fixture
}

test_reject_allow_insecure_transport if {
	fixture := plan_with(
		"Allow",
		"false",
		[bucket_arn, sprintf("%s/*", [bucket_arn])],
	)

	count(deny) == 1 with input as fixture
}

test_reject_incorrect_transport_condition if {
	fixture := plan_with(
		"Deny",
		"true",
		[bucket_arn, sprintf("%s/*", [bucket_arn])],
	)

	count(deny) == 1 with input as fixture
}

test_reject_incomplete_resource_coverage if {
	fixture := plan_with(
		"Deny",
		"false",
		[bucket_arn],
	)

	count(deny) == 1 with input as fixture
}

test_reject_missing_bucket_policy if {
	fixture := {
		"planned_values": {
			"root_module": {
				"resources": [{
					"address": "aws_s3_bucket.uploads",
					"values": {
						"bucket": "test-uploads",
						"arn": bucket_arn,
					},
				}],
			},
		},
	}

	count(deny) == 1 with input as fixture
}
