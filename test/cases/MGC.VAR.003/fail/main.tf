variable "undocumented_var" {
  type = string
}

variable "whitespace_desc_var" {
  description = "   "
  type        = string
}

output "undocumented_out" {
  value = var.undocumented_var
}
