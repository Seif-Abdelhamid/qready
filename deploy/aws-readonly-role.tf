# Read-only role for `qready scan --aws`. Apply it yourself in your own account:
#
#   terraform init && terraform apply -var 'trusted_principal_arn=arn:aws:iam::<account>:user/<you>'
#
# The policy grants exactly the seven describe/list calls qready makes (see qready/cloud_aws.py). None of them can
# change a resource, read key material, export a certificate's private key or read a secret.
# Optional: set github_repository = "owner/repo" to let that repository's workflows assume the role through GitHub
# OIDC (no stored access keys). The OIDC provider for token.actions.githubusercontent.com must already exist.

terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.0" }
  }
}

variable "trusted_principal_arn" {
  description = "IAM user or role allowed to assume the scanner role (your own identity)"
  type        = string
  default     = ""
}

variable "github_repository" {
  description = "owner/repo allowed to assume the role from GitHub Actions on its main branch (optional)"
  type        = string
  default     = ""
}

data "aws_caller_identity" "current" {}

data "aws_iam_policy_document" "trust" {
  dynamic "statement" {
    for_each = var.trusted_principal_arn == "" ? [] : [1]
    content {
      actions = ["sts:AssumeRole"]
      principals {
        type        = "AWS"
        identifiers = [var.trusted_principal_arn]
      }
    }
  }
  dynamic "statement" {
    for_each = var.github_repository == "" ? [] : [1]
    content {
      actions = ["sts:AssumeRoleWithWebIdentity"]
      principals {
        type        = "Federated"
        identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/token.actions.githubusercontent.com"]
      }
      condition {
        test     = "StringEquals"
        variable = "token.actions.githubusercontent.com:aud"
        values   = ["sts.amazonaws.com"]
      }
      condition {
        test     = "StringEquals"
        variable = "token.actions.githubusercontent.com:sub"
        values   = ["repo:${var.github_repository}:ref:refs/heads/main"]
      }
    }
  }
}

data "aws_iam_policy_document" "scan" {
  statement {
    sid = "QreadyReadOnlyInventory"
    actions = [
      "elasticloadbalancing:DescribeLoadBalancers",
      "elasticloadbalancing:DescribeListeners",
      "kms:ListKeys",
      "kms:DescribeKey",
      "acm:ListCertificates",
      "acm:DescribeCertificate",
      "cloudfront:ListDistributions",
    ]
    resources = ["*"] # these list/describe actions do not support resource-level restriction
  }
}

resource "aws_iam_role" "qready_scanner" {
  name                 = "qready-readonly-scanner"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "qready_scanner" {
  name   = "qready-readonly-inventory"
  role   = aws_iam_role.qready_scanner.id
  policy = data.aws_iam_policy_document.scan.json
}

output "role_arn" {
  value = aws_iam_role.qready_scanner.arn
}
