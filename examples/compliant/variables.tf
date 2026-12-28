variable "api_key" {
  description = "API Key para autenticação na Magalu Cloud (fornecida via TF_VAR_api_key)"
  type        = string
  sensitive   = true
}

variable "region" {
  description = "Região da Magalu Cloud"
  type        = string
  default     = "br-ne1"
}

variable "key_pair_id" {
  description = "Key Pair ID do Object Storage (fornecido via TF_VAR_key_pair_id)"
  type        = string
  sensitive   = true
}

variable "key_pair_secret" {
  description = "Key Pair Secret do Object Storage (fornecido via TF_VAR_key_pair_secret)"
  type        = string
  sensitive   = true
}

variable "db_password" {
  description = "Senha do banco de dados DBaaS (fornecida via TF_VAR_db_password)"
  type        = string
  sensitive   = true
}
