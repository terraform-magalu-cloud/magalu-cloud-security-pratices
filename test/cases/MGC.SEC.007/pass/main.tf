variable "api_key" {
  description = "Magalu Cloud API key"
  type        = string
  sensitive   = true
  ephemeral   = true
}

variable "key_pair_secret" {
  description = "Object Storage key pair secret"
  type        = string
  sensitive   = true
  ephemeral   = true
}

provider "mgc" {
  api_key         = var.api_key
  key_pair_id     = "00000000-0000-4000-8000-000000000001"
  key_pair_secret = var.key_pair_secret
  region          = "br-ne1"

  object_storage {
    key_pair {
      key_id     = "00000000-0000-4000-8000-000000000001"
      key_secret = var.key_pair_secret
    }
  }
}

locals {
  environment = "production"
  auth_header = "Bearer ${var.api_key}"
  ssh_key_name = "ops-prod-key"
  database = {
    credentials = {
      password = var.key_pair_secret
    }
  }
}
