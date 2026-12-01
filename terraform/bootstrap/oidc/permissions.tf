locals {
  region = "us-east-1"
  prefix = "acme-health-intake"
  suffix = "81392a4e"

  state_bucket = "arn:aws:s3:::${local.prefix}-evidence-${local.suffix}-tfstate"
  evidence     = "arn:aws:s3:::${local.prefix}-evidence-${local.suffix}"
  uploads      = "arn:aws:s3:::${local.prefix}-uploads-${local.suffix}"
  trail_logs   = "arn:aws:s3:::${local.prefix}-trail-logs-${local.suffix}"

  table = "arn:aws:dynamodb:${local.region}:${local.account}:table/${local.prefix}-submissions-${local.suffix}"

  function = "arn:aws:lambda:${local.region}:${local.account}:function:${local.prefix}-handler-${local.suffix}"

  lambda_role = "arn:aws:iam::${local.account}:role/${local.prefix}-lambda-${local.suffix}"

  kms_key = "arn:aws:kms:${local.region}:${local.account}:key/aa67c459-7a2d-4816-82b2-f165e535cdef"

  trail = "arn:aws:cloudtrail:${local.region}:${local.account}:trail/${local.prefix}-trail-${local.suffix}"

  common_permissions = [
    {
      Sid      = "ReadBackendBucket"
      Effect   = "Allow"
      Action   = ["s3:ListBucket", "s3:GetBucketLocation"]
      Resource = local.state_bucket
    },
    {
      Sid      = "ReadTerraformState"
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = "${local.state_bucket}/capstone/terraform.tfstate"
    },
    {
      Sid    = "ManageStateLock"
      Effect = "Allow"
      Action = [
        "s3:GetObject",
        "s3:PutObject",
        "s3:DeleteObject"
      ]
      Resource = "${local.state_bucket}/capstone/terraform.tfstate.tflock"
    },
    {
      Sid    = "ReadBucketConfiguration"
      Effect = "Allow"
      Action = [
        "s3:Get*",
        "s3:ListBucket",
        "s3:ListBucketVersions"
      ]
      Resource = [
        local.uploads,
        local.evidence,
        local.trail_logs
      ]
    },
    {
      Sid    = "ReadDynamoDBConfiguration"
      Effect = "Allow"
      Action = [
        "dynamodb:Describe*",
        "dynamodb:ListTagsOfResource"
      ]
      Resource = local.table
    },
    {
      Sid    = "ReadLambdaConfiguration"
      Effect = "Allow"
      Action = [
        "lambda:Get*",
        "lambda:List*"
      ]
      Resource = [
        local.function,
        "${local.function}:*"
      ]
    },
    {
      Sid    = "ReadWorkloadIAM"
      Effect = "Allow"
      Action = [
        "iam:GetRole",
        "iam:GetRolePolicy",
        "iam:ListRolePolicies",
        "iam:ListAttachedRolePolicies",
        "iam:ListRoleTags",
        "iam:ListInstanceProfilesForRole"
      ]
      Resource = local.lambda_role
    },
    {
      Sid      = "ReadNetworkConfiguration"
      Effect   = "Allow"
      Action   = ["ec2:Describe*"]
      Resource = "*"
      Condition = {
        StringEquals = {
          "aws:RequestedRegion" = local.region
        }
      }
    },
    {
      Sid    = "ReadAPIConfiguration"
      Effect = "Allow"
      Action = ["apigateway:GET"]
      Resource = [
        "arn:aws:apigateway:${local.region}::/apis",
        "arn:aws:apigateway:${local.region}::/apis/*",
        "arn:aws:apigateway:${local.region}::/tags/*"
      ]
    },
    {
      Sid    = "ReadKMSConfiguration"
      Effect = "Allow"
      Action = [
        "kms:DescribeKey",
        "kms:GetKeyPolicy",
        "kms:GetKeyRotationStatus",
        "kms:ListResourceTags"
      ]
      Resource = local.kms_key
    },
    {
      Sid      = "DescribeCloudTrails"
      Effect   = "Allow"
      Action   = ["cloudtrail:DescribeTrails"]
      Resource = "*"
      Condition = {
        StringEquals = {
          "aws:RequestedRegion" = local.region
        }
      }
    },
    {
      Sid    = "ReadCloudTrail"
      Effect = "Allow"
      Action = [
        "cloudtrail:GetTrail",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:GetEventSelectors",
        "cloudtrail:GetInsightSelectors",
        "cloudtrail:ListTags"
      ]
      Resource = local.trail
    },
    {
      Sid    = "WriteSignedEvidence"
      Effect = "Allow"
      Action = [
        "s3:PutObject",
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:GetObjectRetention"
      ]
      Resource = "${local.evidence}/runs/*"
    },
    {
      Sid    = "EvidenceEncryption"
      Effect = "Allow"
      Action = [
        "kms:GenerateDataKey",
        "kms:Decrypt"
      ]
      Resource = local.kms_key
      Condition = {
        StringEquals = {
          "kms:ViaService" = "s3.${local.region}.amazonaws.com"
        }
        StringLike = {
          "kms:EncryptionContext:aws:s3:arn" = "${local.evidence}/runs/*"
        }
      }
    }
  ]

  apply_permissions = [
    {
      Sid      = "UpdateTerraformState"
      Effect   = "Allow"
      Action   = ["s3:PutObject"]
      Resource = "${local.state_bucket}/capstone/terraform.tfstate"
    },
    {
      Sid    = "ManageUploadsSecurity"
      Effect = "Allow"
      Action = [
        "s3:PutEncryptionConfiguration",
        "s3:PutBucketPolicy",
        "s3:PutBucketVersioning",
        "s3:PutBucketPublicAccessBlock",
        "s3:PutBucketTagging"
      ]
      Resource = local.uploads
    },
    {
      Sid    = "ManageDynamoDBConfiguration"
      Effect = "Allow"
      Action = [
        "dynamodb:UpdateTable",
        "dynamodb:TagResource",
        "dynamodb:UntagResource"
      ]
      Resource = local.table
    },
    {
      Sid    = "ManageLambdaConfiguration"
      Effect = "Allow"
      Action = [
        "lambda:UpdateFunctionConfiguration",
        "lambda:UpdateFunctionCode",
        "lambda:TagResource",
        "lambda:UntagResource"
      ]
      Resource = local.function
    },
    {
      Sid      = "PassExistingLambdaRole"
      Effect   = "Allow"
      Action   = ["iam:PassRole"]
      Resource = local.lambda_role
      Condition = {
        StringEquals = {
          "iam:PassedToService" = "lambda.amazonaws.com"
        }
      }
    },
    {
      Sid      = "EnableKeyRotation"
      Effect   = "Allow"
      Action   = ["kms:EnableKeyRotation"]
      Resource = local.kms_key
    }
  ]
}

resource "aws_iam_role_policy" "capstone" {
  for_each = aws_iam_role.capstone

  name = "capstone-${each.key}-permissions"
  role = each.value.id

  policy = jsonencode({
    Version = "2012-10-17"

    Statement = concat(
      local.common_permissions,
      [for statement in local.apply_permissions : statement if each.key == "apply"]
    )
  })
}
