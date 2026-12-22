# terraform
region = "eu-west-1"
db_password = "tf-db-password"
count_of = 3
enabled = true
tags = {
  owner = "someone"
  secret = "not-top-level"
}
names = ["a", "b"]
api_token = "tf \"quoted\" token"   # trailing
interp = "${var.other}"
/* block
comment = "inside-comment" */
heredoc_secret = <<EOT
line1
line2
EOT
