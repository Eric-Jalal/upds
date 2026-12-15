# A small, realistic Google Cloud application stack used to exercise upds.
# Planned offline: no state and a placeholder access token, so `terraform plan`
# sends no request to Google. Nothing here is ever applied by the examples.

terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "8.12.0"
    }
  }
}

provider "google" {
  project      = "example-project"
  region       = "europe-north1"
  access_token = "placeholder-token-never-sent"
}

resource "google_compute_network" "app" {
  name                    = "app"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "app" {
  name          = "app-europe-north1"
  network       = google_compute_network.app.id
  ip_cidr_range = "10.10.0.0/24"
}

resource "google_compute_firewall" "allow_https" {
  name    = "allow-https"
  network = google_compute_network.app.name
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["web"]
}

resource "google_service_account" "api" {
  account_id   = "api-runtime"
  display_name = "API runtime"
}

resource "google_pubsub_topic" "events" {
  name   = "events"
  labels = { team = "platform" }
}

resource "google_pubsub_subscription" "events_worker" {
  name                 = "events-worker"
  topic                = google_pubsub_topic.events.id
  ack_deadline_seconds = 30
}

resource "google_pubsub_topic_iam_member" "api_publishes" {
  topic  = google_pubsub_topic.events.name
  role   = "roles/pubsub.publisher"
  member = "serviceAccount:${google_service_account.api.email}"
}

resource "google_storage_bucket" "uploads" {
  name                        = "example-project-uploads"
  location                    = "EU"
  uniform_bucket_level_access = true
  versioning {
    enabled = true
  }
}

resource "google_storage_bucket_iam_member" "api_writes_uploads" {
  bucket = google_storage_bucket.uploads.name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.api.email}"
}

resource "google_secret_manager_secret" "db_password" {
  secret_id = "db-password"
  replication {
    auto {}
  }
}

resource "google_cloud_run_v2_service" "api" {
  name     = "api"
  location = "europe-north1"
  template {
    service_account = google_service_account.api.email
    containers {
      image = "europe-north1-docker.pkg.dev/example-project/app/api:1.0.0"
      env {
        name = "DB_PASSWORD"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.db_password.secret_id
            version = "latest"
          }
        }
      }
    }
  }
}

resource "google_compute_instance" "bastion" {
  name         = "bastion"
  machine_type = "e2-micro"
  zone         = "europe-north1-a"
  tags         = ["ssh"]
  labels       = { role = "bastion" }

  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.app.id
  }

  service_account {
    email  = google_service_account.api.email
    scopes = ["cloud-platform"]
  }
}
