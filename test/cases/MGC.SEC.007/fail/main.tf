provider "mgc" {
  api_key = "00000000-0000-4000-8000-000000000000"
  region  = "br-ne1"

  object_storage {
    key_pair {
      key_id     = "public-key-id"
      key_secret = "hardcoded-nested-key-secret"
    }
  }
}

locals {
  api_token = "ghp_ExampleHardcodedToken1234567890"
  database = {
    credentials = {
      password = "HardcodedNestedPassword123!"
    }
  }
  endpoints = [
    "https://api.magalu.cloud",
    {
      token = "HardcodedArrayToken123!"
    }
  ]
}
