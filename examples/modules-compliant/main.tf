# =============================================================================
# Exemplo EM CONFORMIDADE usando módulos públicos da org terraform-magalu-cloud
# =============================================================================

# --- VPC (terraform-mgc-virtual-vpc) ---
module "vpc" {
  source = "github.com/terraform-magalu-cloud/terraform-mgc-virtual-vpc?ref=v1.0.0"

  name              = "vpc-org-compliant"
  description       = "Production VPC provisioned via official org module"
  create_subnetpool = true
  subnetpool_cidr   = "10.10.0.0/16"

  subnets = {
    app = {
      cidr_block        = "10.10.1.0/24"
      availability_zone = "br-ne1-a"
      description       = "Private subnet for application tier"
      dns_nameservers   = ["1.1.1.1", "8.8.8.8"]
    }
  }
}

# --- Security Group (terraform-mgc-security-group) ---
module "security_group" {
  source = "github.com/terraform-magalu-cloud/terraform-mgc-security-group?ref=v2.1.0"

  name                  = "sg-org-compliant"
  description           = "Web security group allowing HTTPS only"
  disable_default_rules = true

  rules = [
    {
      description = "Allow inbound HTTPS traffic on port 443"
      egress      = false
      ipv         = 4
      protocol    = "tcp"
      port_min    = 443
      port_max    = 443
      cidr        = "0.0.0.0/0"
    }
  ]
}

# --- Object Storage (terraform-mgc-object-storage) ---
module "object_storage" {
  source = "github.com/terraform-magalu-cloud/terraform-mgc-object-storage?ref=v1.1.0"

  bucket     = "mgc-org-module-secure-bucket"
  versioning = true
  lock       = true
}

# --- Container Registry (terraform-mgc-container-registry) ---
module "container_registry" {
  source = "github.com/terraform-magalu-cloud/terraform-mgc-container-registry?ref=v1.0.0"

  name                      = "cr-org-compliant"
  create_proxy_cache        = true
  proxy_cache_name          = "cr-org-compliant-proxy"
  proxy_cache_provider_name = "docker-hub"
  proxy_cache_url           = "https://registry-1.docker.io"
  proxy_cache_description   = "Docker Hub HTTPS proxy cache"

  members = {
    dev = {
      user_id = "00000000-0000-0000-0000-000000000010"
      role    = "developer"
    }
  }

  scans = {
    release = {
      tag = "v1.0.0"
    }
  }
}

# --- DBaaS (terraform-mgc-dbaas) ---
module "dbaas" {
  source = "github.com/terraform-magalu-cloud/terraform-mgc-dbaas?ref=v2.0.0"

  name                  = "mysql-org-compliant"
  deployment_type       = "standalone"
  engine_name           = "mysql"
  engine_version        = "8.4"
  instance_type         = "DP2-8-40"
  user                  = "adminuser"
  database_name         = "appdb"
  volume_size           = 20
  volume_type           = "CLOUD_NVME15K"
  backup_enable         = true
  backup_retention_days = 14
  backup_start_at       = "03:00:00"
}
