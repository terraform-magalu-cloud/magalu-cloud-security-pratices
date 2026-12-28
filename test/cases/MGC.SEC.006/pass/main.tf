terraform {
  required_version = ">= 1.11.1"
}

variable "db_password" {
  description = "Ephemeral database password"
  type        = string
  sensitive   = true
  ephemeral   = true
}

variable "legacy_db_password" {
  description = "Password consumed by a persistent resource attribute (ephemeral not applicable)"
  type        = string
  sensitive   = true
}

variable "ssh_key_name" {
  description = "Allowlisted non-secret key name"
  type        = string
}

resource "mgc_dbaas_instances" "example" {
  name     = "db-prod"
  password = var.legacy_db_password
}
