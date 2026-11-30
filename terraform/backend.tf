terraform {
  backend "s3" {
    bucket       = "acme-health-intake-evidence-81392a4e-tfstate"
    key          = "capstone/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}
