variable "region" {
  description = "Região da Magalu Cloud para provisionamento dos recursos"
  type        = string
  default     = "br-ne1"

  validation {
    condition     = contains(["br-ne1", "br-se1"], var.region)
    error_message = "A região deve ser 'br-ne1' ou 'br-se1'."
  }
}

variable "vpc_cidr" {
  description = "Bloco CIDR da VPC de produção"
  type        = string
  default     = "10.10.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0))
    error_message = "O valor de vpc_cidr deve ser um CIDR IPv4 válido."
  }
}

variable "api_key" {
  description = "API Key da Magalu Cloud injetada em tempo de execução"
  type        = string
  sensitive   = true
  ephemeral   = true
}

provider "mgc" {
  api_key = var.api_key
  region  = var.region
}

locals {
  environment = "production"
  vpc_label   = "vpc-prod"
}

output "selected_region" {
  description = "Região selecionada para o ambiente"
  value       = var.region
}
