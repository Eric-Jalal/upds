package tftypes

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestScan(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("main.tf", `
resource "google_pubsub_topic" "events" {
  name = "events"
}
data "google_project" "this" {}
# resource "google_commented_out" "x" {}
/*
resource "google_in_block_comment" "x" {
}
*/
resource google_storage_bucket assets {
  name = "a"
}
`)
	write("extra.tf.json", `{"resource": {"aws_s3_bucket": {"b": {}}}, "data": {"aws_caller_identity": {"me": {}}}}`)
	write(".terraform/modules/modules.json", `{"Modules":[{"Key":"","Source":"","Dir":"."},{"Key":"net","Source":"./net","Dir":"net"}]}`)
	write("net/main.tf", `resource "google_compute_network" "vpc" {`+"\n}\n")
	got, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	want := Types{Resources: []string{"aws_s3_bucket", "google_compute_network", "google_pubsub_topic", "google_storage_bucket"},
		Data: []string{"aws_caller_identity", "google_project"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

func TestExampleStack(t *testing.T) {
	got, err := Scan("../../examples/gcp-app")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Resources) < 8 {
		t.Fatalf("example stack types: %v", got)
	}
}
