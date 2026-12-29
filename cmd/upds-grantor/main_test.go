package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Eric-Jalal/upds/internal/order"
)

func TestKeyAndCheck(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "grantor.key")
	var out bytes.Buffer
	if err := makeKey([]string{"--out", keyFile}, &out); err != nil {
		t.Fatal(err)
	}
	// The private key is in the file, readable by its owner only, and not in what was printed.
	raw, _ := os.ReadFile(keyFile)
	secret := strings.TrimSpace(string(raw))
	key, err := order.ParsePrivate(secret)
	if err != nil {
		t.Fatalf("the key file: %v", err)
	}
	if st, _ := os.Stat(keyFile); st.Mode().Perm() != 0o600 {
		t.Errorf("the key file has mode %v", st.Mode().Perm())
	}
	public := order.FormatPublic(key.Public().(ed25519.PublicKey))
	if strings.Contains(out.String(), secret) || !strings.Contains(out.String(), public) {
		t.Errorf("printed:\n%s", out.String())
	}
	// A second run must not replace a key that may be in use.
	if err := makeKey([]string{"--out", keyFile}, &bytes.Buffer{}); err == nil {
		t.Error("an existing key file was overwritten")
	}
	if err := makeKey(nil, &bytes.Buffer{}); err == nil {
		t.Error("a key was made with no file to put it in")
	}

	// check reads the configuration and the keys, and says what this grantor is.
	brokerPub, _, _ := order.NewKey()
	config := filepath.Join(dir, "grantor.yaml")
	text := "broker: https://approve.example.com\nbroker_keys: [\"" + order.FormatPublic(brokerPub) + "\"]\n" +
		"target: prod\nplatform: aws\naws: {role: terraform-apply}\nkey_file: " + keyFile + "\nstate: " + filepath.Join(dir, "state") + "\n"
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := check([]string{"--config", config}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"target prod on aws",
		"grants to the role terraform-apply and to nothing else, in the inline policy upds-prod (3 slot(s))",
		"has no ceiling of its own: it writes what an approved order says, under the platform's ceiling",
		"asks https://approve.example.com every 5s",
		"carries out orders signed by key " + order.KeyID(brokerPub),
		"signs with key " + order.KeyID(key.Public().(ed25519.PublicKey)),
		public,
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("check does not say %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), secret) {
		t.Error("check printed the private key")
	}

	// With a ceiling of its own, it says so.
	if err := os.WriteFile(config, []byte(text+"ceiling:\n  allow: [\"s3:*\", \"ec2:Describe*\"]\n  deny: [\"s3:DeleteBucket\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := check([]string{"--config", config}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "has a ceiling of its own, which no order can widen:\n  allows only: s3:*, ec2:Describe*\n  never: s3:DeleteBucket\n") {
		t.Errorf("check with a ceiling:\n%s", out.String())
	}
	// A ceiling that only denies allows everything else, and check says it in those words.
	if err := os.WriteFile(config, []byte(text+"ceiling:\n  deny: [\"iam:*\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := check([]string{"--config", config}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "  allows everything that is not denied below\n  never: iam:*\n") {
		t.Errorf("check with a ceiling that only denies:\n%s", out.String())
	}

	// On Kubernetes it says where it grants: in which namespaces, and whether across the cluster.
	for places, want := range map[string]string{
		"  namespaces: [shop, billing]\n":         "grants to User:ci:{run_id} and to nothing else, in the namespaces shop, billing\n",
		"  namespaces: [shop]\n  cluster: true\n": "grants to User:ci:{run_id} and to nothing else, in the namespaces shop, and across the cluster\n",
		"  cluster: true\n":                       "grants to User:ci:{run_id} and to nothing else, across the cluster\n",
	} {
		kube := "broker: https://approve.example.com\nbroker_keys: [\"" + order.FormatPublic(brokerPub) + "\"]\n" +
			"target: prod\nplatform: kubernetes\nkubernetes:\n  subject: \"User:ci:{run_id}\"\n" + places + "key_file: " + keyFile + "\nstate: " + filepath.Join(dir, "state") + "\n"
		if err := os.WriteFile(config, []byte(kube), 0o600); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		if err := check([]string{"--config", config}, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), want) || !strings.Contains(out.String(), "never grants a write on roles or bindings") {
			t.Errorf("check does not say %q:\n%s", want, out.String())
		}
	}
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}

	// A key file that others can read is refused, and so is a key that cannot be read. Neither
	// error repeats the key.
	if err := os.Chmod(keyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := check([]string{"--config", config}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Errorf("a key file with mode 644: %v", err)
	}
	t.Setenv("UPDS_GRANTOR_KEY", secret+"broken")
	if err := check([]string{"--config", config}, &bytes.Buffer{}); err == nil || strings.Contains(err.Error(), secret[8:]) {
		t.Errorf("a key that cannot be read: %v", err)
	}
	// The key may come from the environment, with no file.
	t.Setenv("UPDS_GRANTOR_KEY", secret)
	if err := check([]string{"--config", config}, &bytes.Buffer{}); err != nil {
		t.Errorf("the key from the environment: %v", err)
	}
	if err := check(nil, &bytes.Buffer{}); err == nil {
		t.Error("check ran with no configuration")
	}
}
