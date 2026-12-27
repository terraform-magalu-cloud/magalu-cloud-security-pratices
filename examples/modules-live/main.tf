# =============================================================================
# Exemplo com os módulos públicos VM (v3.3.0) e Kubernetes (v2.0.0)
# Requer TF_VAR_api_key real pois ambos executam data sources na API durante o plan.
# =============================================================================

module "virtual_machine" {
  source = "github.com/terraform-magalu-cloud/terraform-mgc-virtual-machine?ref=v3.3.0"

  name                  = "vm-org-compliant"
  machine_type_name     = "BV1-1-40"
  image_name            = "cloud-ubuntu-24.04 LTS"
  ssh_key_name          = "key-prod-ops"
  attach_public_ip      = false
  backup_enabled        = true
  backup_retention_days = 14
  backup_schedule       = "03:00:00"
}

module "kubernetes" {
  source = "github.com/terraform-magalu-cloud/terraform-mgc-kubernetes?ref=v2.0.0"

  name                 = "k8s-org-compliant"
  description          = "Production Kubernetes cluster provisioned via org module"
  kubernetes_version   = "v1.30.2"
  enabled_server_group = true
  allowed_cidrs        = ["10.10.0.0/16"]

  node_pools = {
    workers = {
      flavor       = "BV2-4-40"
      min_replicas = 2
      max_replicas = 6
    }
  }
}
