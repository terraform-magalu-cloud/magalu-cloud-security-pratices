variable "db_password" {
  description = "Ephemeral database password"
  type        = string
  sensitive   = true
  ephemeral   = true
}
