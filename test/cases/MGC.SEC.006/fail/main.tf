terraform {
  required_version = ">= 1.11.1"
}

variable "db_password" {
  description = "Database password without ephemeral = true"
  type        = string
  sensitive   = true
}

variable "api_token" {
  description = "API token missing both sensitive = true and ephemeral = true"
  type        = string
}
