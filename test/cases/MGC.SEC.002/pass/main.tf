variable "db_password" {
  description = "No hardcoded default secret"
  type        = string
  sensitive   = true
}
