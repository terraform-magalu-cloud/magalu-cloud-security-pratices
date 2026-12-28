resource "local_sensitive_file" "pass" {
  filename = "./prod_ssh.key"
  content  = "private-key-placeholder"
}
