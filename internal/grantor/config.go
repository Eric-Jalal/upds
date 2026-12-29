// Package grantor is the grantor of one target: a small process that runs beside the account or
// project it guards, asks an approval service for its grant orders, checks each one, writes the
// grant with its own narrow rights, and answers with a signed receipt.
//
// It lets nothing in from outside: it only asks. What it may write is fixed in its own
// configuration, on its own machine: the one deploy identity it grants to. An order that names
// another identity is refused, whoever signed it.
package grantor

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Eric-Jalal/upds/internal/ceiling"
	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/kube"
	"github.com/Eric-Jalal/upds/internal/order"
)

// Config is the grantor's configuration.
type Config struct {
	// Broker is the approval service's URL, as its own configuration has it (public_url). Orders
	// name it as their issuer.
	Broker string `yaml:"broker"`
	// BrokerKeys are the public keys the approval service signs orders with
	// (upds-broker order-key). More than one lets a key be replaced without a gap.
	BrokerKeys []string `yaml:"broker_keys"`
	// Target is this grantor's name in the approval service's policy.
	Target     string `yaml:"target"`
	Platform   string `yaml:"platform"` // aws, gcp or kubernetes
	AWS        *AWS   `yaml:"aws"`
	GCP        *GCP   `yaml:"gcp"`
	Kubernetes *Kube  `yaml:"kubernetes"`
	// Slots is how many grants the target may hold at once (default 3), as in the policy.
	Slots int `yaml:"slots"`
	// Ceiling is the most this grantor ever writes, whoever signed the order. It is the
	// grantor's own: the people who run the grantor set it, in its configuration, and neither
	// an order nor the approval service can widen it. The approval service has a ceiling of
	// its own in its policy. This one holds when that service is no longer to be trusted.
	Ceiling *ceiling.Ceiling `yaml:"ceiling"`
	// KeyFile holds the grantor's private key (upds-grantor key). UPDS_GRANTOR_KEY in the
	// environment takes its place.
	KeyFile string `yaml:"key_file"`
	// State is a directory where the grantor remembers what it carried out. It has to outlive a
	// restart.
	State string `yaml:"state"`
	// Poll is how often it asks for orders (default 5s).
	Poll Duration `yaml:"poll"`
}

// AWS is the one role this grantor writes grants onto.
type AWS struct {
	Role       string `yaml:"role"`
	PolicyName string `yaml:"policy_name"`
}

// GCP is the one member this grantor binds grants to, in one project. The member may hold
// placeholders such as {run_id}, as in the approval service's policy: a grant then goes to one
// run.
type GCP struct {
	Project string `yaml:"project"`
	Member  string `yaml:"member"`
	RoleID  string `yaml:"role_id"`
}

// Duration reads "5s" or "1m" from YAML.
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("%q is not a duration such as 5s", n.Value)
	}
	*d = Duration(v)
	return nil
}

var (
	targetPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	placeholder   = regexp.MustCompile(`\{[a-z_]+\}`)
)

// ParseConfig reads and checks a configuration.
func ParseConfig(raw []byte) (*Config, error) {
	var c Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if nullKey(raw, "ceiling") {
		// YAML reads a key with no value as no ceiling at all, which is the opposite of what
		// someone who wrote the key meant.
		return nil, fmt.Errorf("config: %w", ceiling.ErrEmpty)
	}
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	return &c, nil
}

// nullKey reports whether the configuration has the key written with no value under it.
func nullKey(raw []byte, key string) bool {
	var doc yaml.Node
	if yaml.Unmarshal(raw, &doc) != nil || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return false
	}
	root := doc.Content[0]
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == key && root.Content[i+1].Tag == "!!null" {
			return true
		}
	}
	return false
}

func (c *Config) check() error {
	u, err := url.Parse(c.Broker)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname()))) {
		return fmt.Errorf("broker %q: want https://host", c.Broker)
	}
	c.Broker = strings.TrimRight(c.Broker, "/")
	if len(c.BrokerKeys) == 0 {
		return errors.New("broker_keys: give the public key the approval service signs orders with (upds-broker order-key)")
	}
	if _, err := c.Trusted(); err != nil {
		return err
	}
	if !targetPattern.MatchString(c.Target) {
		return errors.New("target: lower-case letters, digits and dashes")
	}
	switch c.Platform {
	case "aws":
		if c.AWS == nil || c.AWS.Role == "" || c.GCP != nil || c.Kubernetes != nil {
			return errors.New("platform aws needs aws.role, and no block of another platform")
		}
		if c.AWS.PolicyName == "" {
			c.AWS.PolicyName = "upds-" + c.Target
		}
	case "gcp":
		if c.GCP == nil || c.GCP.Project == "" || c.GCP.Member == "" || c.GCP.RoleID == "" || c.AWS != nil || c.Kubernetes != nil {
			return errors.New("platform gcp needs gcp.project, gcp.member and gcp.role_id, and no block of another platform")
		}
	case "kubernetes":
		if c.AWS != nil || c.GCP != nil {
			return errors.New("platform kubernetes takes no block of another platform")
		}
		if err := c.Kubernetes.check(); err != nil {
			return err
		}
	default:
		return fmt.Errorf("platform %q: aws, gcp or kubernetes", c.Platform)
	}
	if err := c.Ceiling.Check(c.Platform); err != nil {
		return err
	}
	if c.Platform == "kubernetes" && c.Ceiling != nil {
		// A pattern for a namespace this grantor never grants in can match nothing here. In a
		// deny list that is a pattern that denies nothing, most often a misspelled name.
		for _, list := range [][]string{c.Ceiling.Allow, c.Ceiling.Deny} {
			for _, text := range list {
				if p, err := kube.ParsePattern(text); err == nil && !p.InPlaces(c.Kubernetes.Namespaces, c.Kubernetes.Cluster) {
					return fmt.Errorf("ceiling: the pattern %s names a namespace this grantor does not grant in (%s), so it can match nothing here. Check its spelling",
						text, strings.Join(c.Kubernetes.Namespaces, ", "))
				}
			}
		}
	}
	if c.Slots == 0 {
		c.Slots = 3
	}
	if c.Slots < 1 || c.Slots > 20 {
		return errors.New("slots: between 1 and 20")
	}
	// The names are held to the rules the grant code has, here and not when the first order
	// comes. A placeholder in the member stands for a name.
	last := c.slotName(c.Slots - 1)
	switch c.Platform {
	case "aws":
		err = grant.AWSRequest{Role: c.AWS.Role, PolicyName: last, Actions: []string{"sts:GetCallerIdentity"}, TTL: time.Minute}.Validate()
	case "gcp":
		err = grant.GCPRequest{Project: c.GCP.Project, Member: placeholder.ReplaceAllString(c.GCP.Member, "x"), RoleID: last,
			Permissions: []string{"resourcemanager.projects.get"}, TTL: time.Minute}.Validate()
	}
	if err != nil {
		return err
	}
	if c.Poll == 0 {
		c.Poll = Duration(5 * time.Second)
	}
	if time.Duration(c.Poll) < time.Second || time.Duration(c.Poll) > 5*time.Minute {
		return errors.New("poll: between 1s and 5m")
	}
	return nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// Trusted returns the approval service's keys.
func (c *Config) Trusted() ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	for _, k := range c.BrokerKeys {
		pub, err := order.ParsePublic(k)
		if err != nil {
			return nil, fmt.Errorf("broker_keys: %w", err)
		}
		out = append(out, pub)
	}
	return out, nil
}

// grantee is the identity this grantor grants to, in the words an order uses.
func (c *Config) grantee() string {
	switch c.Platform {
	case "aws":
		return c.AWS.Role
	case "kubernetes":
		return c.Kubernetes.Subject
	}
	return c.GCP.Member
}

// mine reports whether an order's grantee is the identity this grantor was set up for. A
// placeholder in the configured member stands for one name with no slash in it.
func (c *Config) mine(grantee string) bool {
	want := c.grantee()
	if c.Platform == "aws" || !strings.Contains(want, "{") {
		return grantee == want
	}
	var pattern strings.Builder
	pattern.WriteString("^")
	rest := want
	for {
		loc := placeholder.FindStringIndex(rest)
		if loc == nil {
			break
		}
		pattern.WriteString(regexp.QuoteMeta(rest[:loc[0]]))
		pattern.WriteString(`[A-Za-z0-9._-]+`)
		rest = rest[loc[1]:]
	}
	pattern.WriteString(regexp.QuoteMeta(rest))
	pattern.WriteString("$")
	re, err := regexp.Compile(pattern.String())
	return err == nil && re.MatchString(grantee)
}

// slotted reports whether grants are written into a fixed number of places, the slots: inline
// policies of one role on AWS, custom roles of one project on Google Cloud. On Kubernetes every
// grant has objects of its own, so an order's slot limits nothing there.
func (c *Config) slotted() bool { return c.Platform != "kubernetes" }

// slotName is where the grant of a slot is written: the inline policy on AWS, the custom role on
// Google Cloud. The names are the approval service's own (slot 0 has the plain name).
func (c *Config) slotName(slot int) string {
	switch {
	case c.Platform == "kubernetes":
		return "" // a grant on Kubernetes has objects of its own, named after the grant
	case c.Platform == "aws" && slot == 0:
		return c.AWS.PolicyName
	case c.Platform == "aws":
		return fmt.Sprintf("%s-%d", c.AWS.PolicyName, slot)
	case slot == 0:
		return c.GCP.RoleID
	}
	return fmt.Sprintf("%s_%d", c.GCP.RoleID, slot)
}
