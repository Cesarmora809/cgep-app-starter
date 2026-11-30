package compliance.cmmc.lambda_vpc

import rego.v1

plan_with(config, subnet_vpc) := {
	"planned_values": {
		"root_module": {
			"resources": [
				{
					"address": "aws_lambda_function.intake",
					"values": {
						"vpc_config": config,
					},
				},
				{
					"address": "aws_vpc.main",
					"values": {
						"id": "vpc-test",
					},
				},
				{
					"address": "aws_subnet.private[0]",
					"values": {
						"id": "subnet-private-0",
						"vpc_id": "vpc-test",
					},
				},
				{
					"address": "aws_subnet.private[1]",
					"values": {
						"id": "subnet-private-1",
						"vpc_id": subnet_vpc,
					},
				},
				{
					"address": "aws_security_group.lambda",
					"values": {
						"id": "sg-lambda",
						"vpc_id": "vpc-test",
					},
				},
			],
		},
	},
}

valid_config := [{
	"subnet_ids": [
		"subnet-private-0",
		"subnet-private-1",
	],
	"security_group_ids": ["sg-lambda"],
}]

test_valid_vpc_configuration if {
	fixture := plan_with(valid_config, "vpc-test")
	count(deny) == 0 with input as fixture
}

test_reject_missing_vpc_configuration if {
	fixture := plan_with([], "vpc-test")
	count(deny) == 1 with input as fixture
}

test_reject_incorrect_subnet if {
	fixture := plan_with(
		[{
			"subnet_ids": [
				"subnet-private-0",
				"subnet-public-1",
			],
			"security_group_ids": ["sg-lambda"],
		}],
		"vpc-test",
	)

	count(deny) == 1 with input as fixture
}

test_reject_incorrect_security_group if {
	fixture := plan_with(
		[{
			"subnet_ids": [
				"subnet-private-0",
				"subnet-private-1",
			],
			"security_group_ids": ["sg-unapproved"],
		}],
		"vpc-test",
	)

	count(deny) == 1 with input as fixture
}

test_reject_subnet_from_different_vpc if {
	fixture := plan_with(valid_config, "vpc-unapproved")
	count(deny) == 1 with input as fixture
}
