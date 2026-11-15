resource "aws_s3_bucket" "comprobantes" {
  bucket = "demo-comprobantes"
  acl    = "public-read"
}

resource "aws_security_group" "pagos" {
  name = "pagos"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
