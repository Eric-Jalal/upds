terraform {
  required_providers {
    updsdemo = { source = "example/updsdemo" }
  }
}

provider "updsdemo" {}

resource "updsdemo_topic" "events" {
  name       = "events"
  labels     = { team = "payments" }
  publishers = ["svc-api"]
}

resource "updsdemo_topic" "audit" {
  name = "audit"
}
