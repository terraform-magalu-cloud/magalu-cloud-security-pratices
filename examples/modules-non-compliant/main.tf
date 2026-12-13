# =============================================================================
# Exemplo FORA DE CONFORMIDADE usando módulos públicos da org terraform-magalu-cloud
# Demonstra que as políticas Rego detectam violações dentro de child modules!
# =============================================================================

# --- VPC: sem descrição e subnet /16 excessivamente ampla ---
module "vpc" {
  source = "github.com/terraform-magalu-cloud/terraform-mgc-virtual-vpc?ref=v1.0.0"

  name              = "vpc-org-insecure"
  description       = null
  create_subnetpool = true
  subnetpool_cidr   = "10.20.0.0/16"

  subnets = {
    too_large = {
      cidr_block        = "10.20.0.0/16"
      availability_zone = "br-ne1-a"
      description       = null
    }
  }
}

# --- Security Group: SSH (22) aberto para a internet pública (0.0.0.0/0) ---
module "security_group" {
  source = "github.com/terraform-magalu-cloud/terraform-mgc-security-group?ref=v2.1.0"

  name        = "sg-org-insecure"
  description = "Security group exposing SSH publicly"

  rules = [
    {
      description = "Open SSH to public internet"
      egress      = false
      ipv         = 4
      protocol    = "tcp"
      port_min    = 22
      port_max    = 22
      cidr        = "0.0.0.0/0"
    }
  ]
}

# --- Object Storage: sem versioning, sem lock e policy pública Principal="*" ---
module "object_storage" {
  source = "github.com/terraform-magalu-cloud/terraform-mgc-object-storage?ref=v1.1.0"

  bucket     = "mgc-org-module-insecure-bucket"
  versioning = false
  lock       = false

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = ["s3:GetObject", "s3:PutObject"]
        Resource  = ["mgc-org-module-insecure-bucket/*"]
      }
    ]
  })
}

# --- Container Registry: proxy HTTP sem descrição e scan na tag mutável 'latest' ---
module "container_registry" {
  source = "github.com/terraform-magalu-cloud/terraform-mgc-container-registry?ref=v1.0.0"

  name                      = "cr-org-insecure"
  create_proxy_cache        = true
  proxy_cache_name          = "cr-org-insecure-proxy"
  proxy_cache_provider_name = "docker-hub"
  proxy_cache_url           = "http://registry-1.docker.io"
  proxy_cache_description   = null

  scans = {
    mutable = {
      tag = "latest"
    }
  }
}

# --- DBaaS: retenção de backup menor que 7 dias ---
module "dbaas" {
  source = "github.com/terraform-magalu-cloud/terraform-mgc-dbaas?ref=v2.0.0"

  name                  = "mysql-org-insecure"
  deployment_type       = "standalone"
  engine_name           = "mysql"
  engine_version        = "8.4"
  instance_type         = "DP2-8-40"
  user                  = "adminuser"
  database_name         = "appdb"
  volume_size           = 20
  volume_type           = "CLOUD_NVME15K"
  backup_enable         = true
  backup_retention_days = 2
}
