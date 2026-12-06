# qready IaC fixture: never applied; every resource is a test case

resource "aws_lb_listener" "legacy" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/demo/1"
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
  certificate_arn   = "arn:aws:acm:us-east-1:111122223333:certificate/demo"
  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/demo/1"
  }
}

resource "aws_lb_listener" "pq" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/demo/1"
  port              = 8443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
  certificate_arn   = "arn:aws:acm:us-east-1:111122223333:certificate/demo"
  default_action {
    type             = "forward"
    target_group_arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/demo/1"
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/demo/1"
  port              = 80
  protocol          = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_kms_key" "signing" {
  description              = "token signing"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "RSA_3072"
}

resource "aws_kms_key" "pq_signing" {
  description              = "post-quantum signing"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ML_DSA_65"
}

resource "aws_kms_key" "data" {
  description = "envelope encryption (SYMMETRIC_DEFAULT)"
}

resource "aws_kms_key" "from_variable" {
  description              = "spec chosen elsewhere"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = var.signing_key_spec
}

resource "aws_acm_certificate" "api" {
  domain_name       = "api.example.com"
  validation_method = "DNS"
  key_algorithm     = "EC_prime256v1"
}

resource "aws_cloudfront_distribution" "site" {
  enabled = true
  viewer_certificate {
    acm_certificate_arn      = "arn:aws:acm:us-east-1:111122223333:certificate/demo"
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1_2016"
  }
}

resource "azurerm_key_vault_key" "signer" {
  name         = "signer"
  key_vault_id = "kv-id"
  key_type     = "RSA-HSM"
  key_size     = 2048
  key_opts     = ["sign", "verify"]
}

resource "azurerm_storage_account" "logs" {
  name                     = "logs"
  resource_group_name      = "rg"
  location                 = "eastus"
  account_tier             = "Standard"
  account_replication_type = "LRS"
  min_tls_version          = "TLS1_0"
}

resource "google_kms_crypto_key" "ec" {
  name     = "ec-signer"
  key_ring = "ring"
  purpose  = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "EC_SIGN_P256_SHA256"
  }
}

resource "google_kms_crypto_key" "mldsa" {
  name     = "pq-signer"
  key_ring = "ring"
  purpose  = "ASYMMETRIC_SIGN"
  version_template {
    algorithm = "PQ_SIGN_ML_DSA_65"
  }
}
