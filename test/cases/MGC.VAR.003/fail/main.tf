variable "undocumented_var" {
  type = string
}

output "undocumented_out" {
  value = var.undocumented_var
}
