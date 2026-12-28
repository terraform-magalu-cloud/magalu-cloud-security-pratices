# Exemplo PROPOSITALMENTE FORA DE CONFORMIDADE para análise estática HCL (Camada 2)

variable "vpc_cidr" {
  description = "CIDR sem bloco validation"
  type        = string
}

variable "untyped_and_undocumented" {}

variable "db_password" {
  description = "Senha sem ephemeral = true"
  type        = string
  sensitive   = true
}

provider "mgc" {
  api_key = "00000000-0000-4000-8000-000000000000"
  region  = "br-ne1"
}

locals {
  api_token = "ghp_ExampleHardcodedToken1234567890"
}

output "vpc_cidr_out" {
  value = var.vpc_cidr
}
