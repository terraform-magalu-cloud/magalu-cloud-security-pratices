# =============================================================================
# Exemplo EM CONFORMIDADE com todas as políticas Rego (0 violações esperadas)
# =============================================================================

# --- Network ---
resource "mgc_network_vpcs" "prod" {
  name        = "vpc-prod"
  description = "VPC de produção com segmentação privada"
}

resource "mgc_network_subnetpools" "prod" {
  name        = "pool-prod"
  description = "Pool de endereços privados de produção"
  cidr        = "10.10.0.0/16"
}

resource "mgc_network_vpcs_subnets" "app" {
  name              = "subnet-app-prod"
  description       = "Subnet privada da camada de aplicação"
  vpc_id            = mgc_network_vpcs.prod.id
  subnetpool_id     = mgc_network_subnetpools.prod.id
  cidr_block        = "10.10.1.0/24"
  ip_version        = "IPv4"
  availability_zone = "br-ne1-a"
  dns_nameservers   = ["1.1.1.1", "8.8.8.8"]
}

resource "mgc_network_nat_gateway" "prod" {
  name              = "nat-prod"
  description       = "NAT Gateway para saída controlada das subnets privadas"
  vpc_id            = mgc_network_vpcs.prod.id
  availability_zone = "br-ne1-a"
}

resource "mgc_network_security_groups" "web" {
  name                  = "sg-web-prod"
  description           = "Security Group para camada web (somente HTTPS)"
  disable_default_rules = true
}

resource "mgc_network_security_groups_rules" "allow_https" {
  security_group_id = mgc_network_security_groups.web.id
  description       = "Permite tráfego HTTPS (443) de entrada"
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 443
  port_range_max    = 443
  remote_ip_prefix  = "0.0.0.0/0"
}

# --- Storage (Object & Block) ---
resource "mgc_object_storage_buckets" "artifacts" {
  bucket     = "mgc-prod-artifacts-secure"
  versioning = true
  lock       = true
}

resource "mgc_block_storage_volumes" "data" {
  name      = "vol-data-prod"
  size      = 50
  type      = "cloud_nvme1k"
  encrypted = true
}

resource "mgc_block_storage_schedule" "daily" {
  name                              = "schedule-daily-prod"
  description                       = "Agenda diária de backup com retenção de 14 dias"
  snapshot_type                     = "instant"
  policy_retention_in_days          = 14
  policy_frequency_daily_start_time = "02:00:00"
}

resource "mgc_block_storage_schedule_attach" "data_daily" {
  schedule_id = mgc_block_storage_schedule.daily.id
  volume_id   = mgc_block_storage_volumes.data.id
}

# --- Virtual Machine ---
resource "mgc_virtual_machine_instances" "app" {
  name                     = "vm-app-prod-01"
  machine_type             = "BV1-1-40"
  image                    = "cloud-ubuntu-24.04 LTS"
  ssh_key_name             = "key-prod-ops"
  allocate_public_ipv4     = false
  creation_security_groups = [mgc_network_security_groups.web.id]
}

# --- Database ---
resource "mgc_dbaas_parameter_groups" "mysql_prod" {
  name           = "pg-mysql-prod"
  description    = "Parameter group customizado para MySQL de produção"
  engine_name    = "mysql"
  engine_version = "8.0"
}

resource "mgc_dbaas_instances" "prod" {
  name                  = "db-prod-01"
  instance_type         = "cloud-dbaas-gp1.small"
  volume_size           = 50
  engine_name           = "mysql"
  engine_version        = "8.0"
  user                  = "appadmin"
  password              = var.db_password
  backup_retention_days = 14
  backup_start_at       = "03:00:00"
  parameter_group       = mgc_dbaas_parameter_groups.mysql_prod.id
}

# --- Kubernetes ---
resource "mgc_kubernetes_cluster" "prod" {
  name                 = "k8s-prod"
  description          = "Cluster Kubernetes de produção com API restrita"
  enabled_server_group = true
  allowed_cidrs        = ["10.10.0.0/16"]
}

resource "mgc_kubernetes_nodepool" "workers" {
  cluster_id         = mgc_kubernetes_cluster.prod.id
  name               = "np-workers"
  flavor_name        = "cloud-k8s.gp1.medium"
  replicas           = 2
  min_replicas       = 2
  max_replicas       = 6
  availability_zones = ["br-ne1-a", "br-ne1-b"]
}

# --- Container Registry ---
resource "mgc_container_registry_proxy_cache" "dockerhub" {
  name          = "proxy-dockerhub-prod"
  provider_name = "docker-hub"
  url           = "https://registry-1.docker.io"
  description   = "Proxy cache HTTPS do Docker Hub para workloads de produção"
}

resource "mgc_container_registry_member" "ci_bot" {
  registry_id = "00000000-0000-0000-0000-000000000001"
  user_id     = "00000000-0000-0000-0000-000000000002"
  role        = "developer"
}

resource "mgc_container_registry_scan" "release_scan" {
  registry_id   = "00000000-0000-0000-0000-000000000001"
  repository_id = "00000000-0000-0000-0000-000000000002"
  digest_or_tag = "v1.0.0"
}
