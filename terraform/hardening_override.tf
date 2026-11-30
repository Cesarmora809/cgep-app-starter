# GAP-02 - DynamoDB customer-managed encryption

resource "aws_dynamodb_table" "intake" {
  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.cmk.arn
  }
}

# GAP-05 - Place Lambda in existing private subnets
# SC.L2-3.13.1

resource "aws_lambda_function" "intake" {
  vpc_config {
    subnet_ids         = aws_subnet.private[*].id
    security_group_ids = [aws_security_group.lambda.id]
  }

}

# GAP-07 - Least privilege
# AC.L2-3.1.5

resource "aws_iam_role_policy" "lambda_inline" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "WritePatientSubmission"
        Effect   = "Allow"
        Action   = "dynamodb:PutItem"
        Resource = aws_dynamodb_table.intake.arn
      },
      {
        Sid      = "WritePatientAttachment"
        Effect   = "Allow"
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.uploads.arn}/uploads/*"
      },
      {
        Sid    = "UseCustomerManagedKey"
        Effect = "Allow"
        Action = [
          "kms:GenerateDataKey",
          "kms:Decrypt",
          "kms:DescribeKey"
        ]
        Resource = aws_kms_key.cmk.arn
        Condition = {
          StringEquals = {
            "kms:ViaService" = [
              "s3.${var.aws_region}.amazonaws.com",
              "dynamodb.${var.aws_region}.amazonaws.com"
            ]
          }
        }
      }
    ]
  })
}
