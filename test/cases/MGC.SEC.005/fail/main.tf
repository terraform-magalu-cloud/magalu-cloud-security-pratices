resource "local_file" "fail" {
  filename = "./prod_ssh.key"
  content  = "private-key-placeholder"
}
