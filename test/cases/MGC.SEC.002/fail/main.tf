variable "db_password" {
  description = "Hardcoded default secret"
  type        = string
  sensitive   = true
  default     = "HardcodedSecret123!"
}
