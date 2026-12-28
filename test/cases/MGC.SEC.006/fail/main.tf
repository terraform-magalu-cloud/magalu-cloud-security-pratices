variable "db_password" {
  description = "Database password without ephemeral = true"
  type        = string
  sensitive   = true
}
