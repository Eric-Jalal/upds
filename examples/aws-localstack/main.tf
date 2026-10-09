terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region = "eu-north-1"
}

resource "aws_kms_key" "data" {
  description             = "Data key"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

resource "aws_s3_bucket" "logs" {
  bucket        = "upds-demo-logs-bucket"
  force_destroy = true
  tags          = { env = "demo" }
}

resource "aws_dynamodb_table" "orders" {
  name         = "orders"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.data.arn
  }
  point_in_time_recovery { enabled = true }
}

resource "aws_sqs_queue" "events" {
  name                       = "events"
  visibility_timeout_seconds = 60
  kms_master_key_id          = aws_kms_key.data.id
}

resource "aws_iam_role" "lambda" {
  name = "upds-demo-lambda"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    name = "logs"
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"], Resource = "*" }]
    })
  }
}

data "archive_file" "fn" {
  type        = "zip"
  output_path = "${path.module}/fn.zip"
  source {
    content  = "exports.handler = async () => ({ ok: true });"
    filename = "index.js"
  }
}

resource "aws_lambda_function" "api" {
  function_name = "upds-demo-api"
  role          = aws_iam_role.lambda.arn
  handler       = "index.handler"
  runtime       = "nodejs20.x"
  filename      = data.archive_file.fn.output_path
  kms_key_arn   = aws_kms_key.data.arn
  environment {
    variables = { TABLE = aws_dynamodb_table.orders.name }
  }
  tracing_config { mode = "Active" }
}

resource "aws_security_group" "web" {
  name        = "web"
  description = "web ingress"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
