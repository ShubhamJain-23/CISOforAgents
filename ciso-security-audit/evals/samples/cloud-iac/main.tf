resource "aws_s3_bucket" "data" {
  bucket = "company-customer-data"
  acl    = "public-read"
}

resource "aws_security_group" "allow_all" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
