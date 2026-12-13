# =============================================================================
# Exemplo PROPOSITALMENTE FORA DE CONFORMIDADE (para testar detecção Rego)
# =============================================================================

# --- Network: SSH público, sem disable_default_rules, sem descrições, subnet /16 ---
resource "mgc_network_vpcs" "insecure" {
  name = "vpc-insecure"
}

resource "mgc_network_vpcs_subnets" "too_large" {
  name              = "subnet-too-large"
  vpc_id            = mgc_network_vpcs.insecure.id
  subnetpool_id     = "00000000-0000-0000-0000-000000000001"
  cidr_block        = "10.20.0.0/16"
  ip_version        = "IPv4"
  availability_zone = "br-ne1-a"
}

resource "mgc_network_security_groups" "insecure" {
  name                  = "sg-insecure"
  disable_default_rules = false
}

resource "mgc_network_security_groups_rules" "public_ssh" {
  security_group_id = mgc_network_security_groups.insecure.id
  direction         = "ingress"
  ethertype         = "IPv4"
  protocol          = "tcp"
  port_range_min    = 22
  port_range_max    = 22
  remote_ip_prefix  = "0.0.0.0/0"
}

# --- Storage: Bucket público sem versioning/lock e volume sem criptografia/backup ---
resource "mgc_object_storage_buckets" "public_bucket" {
  bucket     = "mgc-insecure-public-bucket"
  versioning = false
  lock       = false
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = ["s3:GetObject", "s3:PutObject"]
        Resource  = ["mgc-insecure-public-bucket/*"]
      }
    ]
  })
}

resource "mgc_block_storage_volumes" "unencrypted" {
  name      = "vol-unencrypted"
  size      = 20
  type      = "cloud_nvme1k"
  encrypted = false
}

# --- Virtual Machine: IP público, sem SG explícito e sem SSH key ---
resource "mgc_virtual_machine_instances" "insecure" {
  name                 = "vm-insecure"
  machine_type         = "BV1-1-40"
  image                = "cloud-ubuntu-24.04 LTS"
  allocate_public_ipv4 = true
}

# --- Database: Retenção < 7 dias, sem backup_start_at e sem parameter_group ---
resource "mgc_dbaas_instances" "insecure" {
  name                  = "db-insecure"
  instance_type         = "cloud-dbaas-gp1.small"
  volume_size           = 10
  engine_name           = "mysql"
  engine_version        = "8.0"
  user                  = "adminuser"
  password              = var.db_password
  backup_retention_days = 2
}

# --- Kubernetes: API aberta 0.0.0.0/0, sem descrição, anti-afinidade desligada, single-AZ ---
resource "mgc_kubernetes_cluster" "insecure" {
  name                 = "k8s-insecure"
  enabled_server_group = false
  allowed_cidrs        = ["0.0.0.0/0"]
}

resource "mgc_kubernetes_nodepool" "insecure" {
  cluster_id         = mgc_kubernetes_cluster.insecure.id
  name               = "np-insecure"
  flavor_name        = "cloud-k8s.gp1.small"
  replicas           = 1
  min_replicas       = 3
  max_replicas       = 2
  availability_zones = ["br-ne1-a"]
}

# --- Container Registry: HTTP proxy cache sem descrição, role admin, scan latest ---
resource "mgc_container_registry_proxy_cache" "insecure" {
  name          = "proxy-insecure"
  provider_name = "docker-hub"
  url           = "http://registry-1.docker.io"
}

resource "mgc_container_registry_member" "admin_member" {
  registry_id = "00000000-0000-0000-0000-000000000001"
  user_id     = "00000000-0000-0000-0000-000000000002"
  role        = "admin"
}

resource "mgc_container_registry_scan" "mutable_tag" {
  registry_id   = "00000000-0000-0000-0000-000000000001"
  repository_id = "00000000-0000-0000-0000-000000000002"
  digest_or_tag = "latest"
}
