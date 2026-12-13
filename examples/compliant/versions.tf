terraform {
  required_version = ">= 1.11.1"

  required_providers {
    mgc = {
      source  = "MagaluCloud/mgc"
      version = ">= 0.56.0"
    }
  }
}

provider "mgc" {
  api_key         = var.api_key
  region          = var.region
  key_pair_id     = var.key_pair_id
  key_pair_secret = var.key_pair_secret
}
