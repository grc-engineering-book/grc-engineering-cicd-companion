variable "region" {
  type    = string
  default = "us-east-1"
}

variable "environment" {
  type = string
  validation {
    condition     = contains(["dev", "staging", "production"], var.environment)
    error_message = "environment must be dev, staging or production."
  }
}

variable "data_class" {
  type    = string
  default = "phi"
}

variable "kms_key_arn" {
  type        = string
  description = "Customer managed key for claims data (SC-28, SC-12)."
}
