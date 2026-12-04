terraform {
  required_version = ">= 1.11"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # Native S3 state locking (use_lockfile) is GA in Terraform 1.11.
  # Bucket, key and region come from -backend-config at init time.
  backend "s3" {
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.region

  default_tags {
    tags = {
      system      = "claims-platform"
      owner       = "platform-engineering"
      data_class  = var.data_class
      managed_by  = "terraform"
      environment = var.environment
    }
  }
}
