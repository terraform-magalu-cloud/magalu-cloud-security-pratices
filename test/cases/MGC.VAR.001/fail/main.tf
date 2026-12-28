variable "vpc_cidr" {
  description = "CIDR block without validation"
  type        = string
}

variable "region" {
  description = "Region with empty validation block"
  type        = string

  validation {}
}
