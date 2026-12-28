terraform {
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

variable "api_key" {
  type    = string
  default = ""
}

variable "region" {
  type    = string
  default = "br-ne1"
}

variable "key_pair_id" {
  type    = string
  default = ""
}

variable "key_pair_secret" {
  type    = string
  default = ""
}

resource "mgc_object_storage_buckets" "bucket_fail" {
  bucket     = "bucket-fail-public-write"
  versioning = true
  lock       = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = ["s3:PutObject"]
        Resource  = ["bucket-fail-public-write/*"]
      }
    ]
  })
}
