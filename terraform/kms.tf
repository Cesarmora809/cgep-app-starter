# Layer 1 - Customer-managed encryption
# GAP-01 and GAP-02
# Primary framework: CMMC Level 2

resource "aws_kms_key" "cmk" {
  description             = "Acme Health customer-managed encryption key"
  enable_key_rotation     = true
  deletion_window_in_days = 7

  tags = {
    Purpose = "acme-health-encryption"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "uploads" {
  bucket = aws_s3_bucket.uploads.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.cmk.arn
    }
  }
}
