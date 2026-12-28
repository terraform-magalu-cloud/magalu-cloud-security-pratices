variable "vpc_cidr" {
  description = "Validated CIDR block"
  type        = string

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0))
    error_message = "Must be a valid IPv4 CIDR block."
  }
}

variable "region" {
  description = "Validated Magalu Cloud region with multiple blocks"
  type        = string

  validation {
    condition     = contains(["br-ne1", "br-se1"], var.region)
    error_message = "Region must be br-ne1 or br-se1."
  }

  validation {
    condition     = length(var.region) > 0
    error_message = "Region must not be empty."
  }
}

# Non-critical variables that previously caused regex substring false positives
variable "report_name" {
  description = "Report output name"
  type        = string
}

variable "controller" {
  description = "Controller identifier"
  type        = string
}

variable "prevent_destroy" {
  description = "Lifecycle toggle"
  type        = bool
}
