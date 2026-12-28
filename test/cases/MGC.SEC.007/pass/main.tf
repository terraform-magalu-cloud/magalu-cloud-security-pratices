variable "api_key" {
  description = "Magalu Cloud API key"
  type        = string
  sensitive   = true
}

provider "mgc" {
  api_key = var.api_key
  region  = "br-ne1"
}

locals {
  environment = "production"
}
