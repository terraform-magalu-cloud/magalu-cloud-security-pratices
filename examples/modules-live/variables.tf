variable "api_key" {
  description = "API Key real da Magalu Cloud (obrigatória pois os módulos VM e Kubernetes consultam data sources da API durante o plan)"
  type        = string
  sensitive   = true
}

variable "region" {
  description = "Região da Magalu Cloud"
  type        = string
  default     = "br-ne1"
}
