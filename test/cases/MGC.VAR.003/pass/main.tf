variable "documented_var" {
  description = "Documented input variable"
  type        = string
}

output "documented_out" {
  description = "Documented output value"
  value       = var.documented_var
}
