# METADATA
# title: GAP-05 - Lambda VPC enforcement
# custom:
#   framework: cmmc-level-2
#   controls:
#     - "SC.L2-3.13.1"
#   severity: high
#   remediation: Connect Lambda to the existing VPC private subnets and designated security group.

package compliance.cmmc.lambda_vpc

import rego.v1

resource_at(address) := resource if {
	some resource in input.planned_values.root_module.resources
	resource.address == address
}

compliant if {
	lambda := resource_at("aws_lambda_function.intake")
	vpc := resource_at("aws_vpc.main")
	subnet0 := resource_at("aws_subnet.private[0]")
	subnet1 := resource_at("aws_subnet.private[1]")
	group := resource_at("aws_security_group.lambda")

	is_string(vpc.values.id)
	vpc.values.id != ""

	subnet0.values.vpc_id == vpc.values.id
	subnet1.values.vpc_id == vpc.values.id
	group.values.vpc_id == vpc.values.id

	is_string(subnet0.values.id)
	is_string(subnet1.values.id)
	is_string(group.values.id)

	subnet0.values.id != ""
	subnet1.values.id != ""
	group.values.id != ""

	subnet0.values.id != subnet1.values.id

	some config in lambda.values.vpc_config

	actual_subnets := {id | some id in config.subnet_ids}
	expected_subnets := {subnet0.values.id, subnet1.values.id}

	actual_groups := {id | some id in config.security_group_ids}
	expected_groups := {group.values.id}

	actual_subnets == expected_subnets
	actual_groups == expected_groups
}

deny contains msg if {
	not compliant

	msg := "SC.L2-3.13.1 / GAP-05: Lambda must use both designated private subnets and the designated security group in the existing VPC."
}
