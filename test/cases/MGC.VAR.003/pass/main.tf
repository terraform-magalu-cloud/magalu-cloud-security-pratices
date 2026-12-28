variable "documented_var" {
  description = "Documented input variable"
  type        = string
}

variable "documented_tags" {
  description = "Tags applied to resources"
  type        = map(string)
}

output "documented_out" {
  description = "Documented output value"
  value       = var.documented_var
}

output "documented_tags_out" {
  description = "Documented tags output"
  value       = var.documented_tags
}
