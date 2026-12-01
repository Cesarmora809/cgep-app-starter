terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "5.100.0"
    }
  }

  backend "s3" {
    bucket       = "acme-health-intake-evidence-81392a4e-tfstate"
    key          = "bootstrap/oidc.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = "us-east-1"
}

data "aws_caller_identity" "current" {}

locals {
  account = data.aws_caller_identity.current.account_id

  oidc_provider = "arn:aws:iam::${local.account}:oidc-provider/token.actions.githubusercontent.com"

  subject = "repo:Cesarmora809@294329865/cgep-app-starter@1478515497"

  roles = {
    plan  = "${local.subject}:pull_request"
    apply = "${local.subject}:ref:refs/heads/main"
  }
}

resource "aws_iam_role" "capstone" {
  for_each = local.roles

  name                 = "cgep-capstone-${each.key}"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = {
        Federated = local.oidc_provider
      }
      Action = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud"           = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub"           = each.value
          "token.actions.githubusercontent.com:actor_id"      = "294329865"
          "token.actions.githubusercontent.com:repository_id" = "1478515497"
        }
      }
    }]
  })

  tags = {
    Project   = "cgep-capstone"
    ManagedBy = "terraform"
    Purpose   = each.key
  }
}

output "plan_role_arn" {
  value = aws_iam_role.capstone["plan"].arn
}

output "apply_role_arn" {
  value = aws_iam_role.capstone["apply"].arn
}
