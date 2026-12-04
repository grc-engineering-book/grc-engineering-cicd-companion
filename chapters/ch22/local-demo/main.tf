# Uses only the built-in terraform_data resource, so plans can be
# generated offline to test the plan summary script.

variable "image_tag" {
  type    = string
  default = "1.4.2"
}

variable "keep_legacy" {
  type    = bool
  default = true
}

resource "terraform_data" "service" {
  triggers_replace = [var.image_tag]
}

resource "terraform_data" "config" {
  input = { replicas = 3, tag = var.image_tag }
}

resource "terraform_data" "legacy_queue" {
  count = var.keep_legacy ? 1 : 0
  input = "legacy"
}
