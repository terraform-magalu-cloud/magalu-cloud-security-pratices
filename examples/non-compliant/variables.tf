variable "api_key" {
  description = "API Key para autenticação na Magalu Cloud (formato UUID; pode ser mock para terraform plan)"
  type        = string
  sensitive   = true
  default     = "00000000-0000-0000-0000-000000000000"
}

variable "region" {
  description = "Região da Magalu Cloud"
  type        = string
  default     = "br-ne1"
}

variable "key_pair_id" {
  description = "Key Pair ID do Object Storage (pode ser mock para terraform plan)"
  type        = string
  sensitive   = true
  default     = "00000000-0000-0000-0000-000000000001"
}

variable "key_pair_secret" {
  description = "Key Pair Secret do Object Storage (pode ser mock para terraform plan)"
  type        = string
  sensitive   = true
  default     = "00000000-0000-0000-0000-000000000002"
}

variable "db_password" {
  description = "Senha do banco de dados DBaaS"
  type        = string
  sensitive   = true
  default     = "ChangeMeStrongPassword123!"
}
