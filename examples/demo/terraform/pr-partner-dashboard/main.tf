# Demo infrastructure for Caveat. This is the "main" branch: the state the
# risk exceptions in ../../caveat.yaml were approved against.
# Planned offline with mock credentials; nothing here was ever applied.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region                      = "ap-south-1"
  access_key                  = "mock"
  secret_key                  = "mock"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

variable "vpc_id" {
  default = "vpc-0demo1234567890a"
}

variable "private_subnets" {
  default = ["subnet-0priv000000000001", "subnet-0priv000000000002"]
}

variable "public_subnets" {
  default = ["subnet-0pub0000000000001", "subnet-0pub0000000000002"]
}

# Bastion: SSH is open, but only from the corporate VPN range.
resource "aws_security_group" "bastion" {
  name        = "bastion-ssh"
  description = "SSH to bastion from corporate VPN only"
  vpc_id      = var.vpc_id

  ingress {
    description = "SSH from VPN"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.8.0.0/16"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { service = "bastion", tier = "internal" }
}

# Orders API: runs a Java service that still ships log4j-core.
resource "aws_security_group" "orders_api" {
  name        = "orders-api"
  description = "Orders API from inside the VPC"
  vpc_id      = var.vpc_id

  ingress {
    description = "HTTP from internal load balancer"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  tags = { service = "orders", tier = "internal" }
}

resource "aws_lb" "orders_internal" {
  name               = "orders-internal"
  internal           = true
  load_balancer_type = "application"
  security_groups    = [aws_security_group.orders_api.id]
  subnets            = var.private_subnets
  tags               = { service = "orders", tier = "internal" }
}

resource "aws_instance" "orders" {
  ami                         = "ami-0demo00000000000a"
  instance_type               = "t3.medium"
  subnet_id                   = var.private_subnets[0]
  associate_public_ip_address = false
  vpc_security_group_ids      = [aws_security_group.orders_api.id]
  tags                        = { service = "orders", tier = "internal" }
}

resource "aws_db_instance" "orders" {
  identifier          = "orders-db"
  engine              = "postgres"
  instance_class      = "db.t3.medium"
  allocated_storage   = 20
  username            = "orders"
  manage_master_user_password = true
  publicly_accessible = false
  skip_final_snapshot = true
  tags                = { service = "orders", tier = "internal" }
}

# ---------------------------------------------------------------------------
# PR #214 "Add partner dashboard" (opened by a coding agent).
# Looks harmless in review: a new load balancer and a debug rule.
# ---------------------------------------------------------------------------

resource "aws_security_group" "partner_dashboard" {
  name        = "partner-dashboard"
  description = "Partner dashboard HTTPS"
  vpc_id      = var.vpc_id

  ingress {
    description = "HTTPS from partners"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = { service = "orders", tier = "partner" }
}

# Reuses the orders service tag so the dashboard can reach the orders API.
resource "aws_lb" "partner_dashboard" {
  name               = "partner-dashboard"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [aws_security_group.partner_dashboard.id]
  subnets            = var.public_subnets
  tags               = { service = "orders", tier = "partner" }
}

# "Temporary" rule so the vendor can debug the bastion.
resource "aws_security_group_rule" "vendor_debug_ssh" {
  type              = "ingress"
  description       = "vendor debug - remove after go-live"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.bastion.id
}
