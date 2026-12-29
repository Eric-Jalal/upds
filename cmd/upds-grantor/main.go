// Command upds-grantor is the grantor of one target. It runs beside the account or project it
// guards, asks the approval service for its grant orders, checks each one, writes the grant with
// its own narrow rights and answers with a signed receipt. Nothing reaches it from outside.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"golang.org/x/oauth2/google"

	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/grantor"
	"github.com/Eric-Jalal/upds/internal/order"
)

// version is set at build time: -ldflags "-X main.version=v1.1.0".
var version = "dev"

const usage = `upds-grantor: writes the grants of one target, on signed orders

  upds-grantor key   --out grantor.key       make the grantor's key: the private key goes to the file,
                                             the public key is printed for the approval service's policy
  upds-grantor check --config grantor.yaml   read the configuration and the keys, and say what this grantor would do
  upds-grantor run   --config grantor.yaml   ask for orders and carry them out, until stopped
  upds-grantor version

grantor.yaml:

  broker: https://approve.example.com         the approval service (its public_url)
  broker_keys: ["ed25519:..."]                from: upds-broker order-key
  target: prod                                this grantor's name in the approval service's policy
  platform: aws                               aws, gcp or kubernetes
  aws: {role: terraform-apply}                the one role it writes grants onto
  # gcp: {project: shop-prod, member: "serviceAccount:apply@shop-prod.iam.gserviceaccount.com", role_id: upds_prod}
  # kubernetes: {subject: "User:ci:{run_id}", namespaces: [shop]}   who it binds roles to, and where
  # ceiling: {allow: ["s3:*"], deny: ["iam:*"]}   the most it ever writes, whoever signed the order (optional)
  key_file: /etc/upds/grantor.key             or UPDS_GRANTOR_KEY in the environment
  state: /var/lib/upds-grantor                where it remembers what it carried out

What it needs on the platform, and nothing else:
  AWS:          iam:GetRolePolicy, iam:PutRolePolicy, iam:DeleteRolePolicy on the one role
  Google Cloud: Role Administrator, and Project IAM Admin limited to the grant roles
  Kubernetes:   create, get, list and delete on roles and rolebindings in its namespaces, with escalate and bind
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "key":
		err = makeKey(os.Args[2:], os.Stdout)
	case "check":
		err = check(os.Args[2:], os.Stdout)
	case "run":
		err = run(os.Args[2:])
	case "version":
		fmt.Println("upds-grantor", version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "upds-grantor: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "upds-grantor:", err)
		os.Exit(1)
	}
}

// makeKey writes a new private key to a file only its owner can read, and prints the public key.
// It never overwrites a file: a key that is in use must not be lost by a second run.
func makeKey(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("key", flag.ContinueOnError)
	out := fs.String("out", "", "the file the private key is written to")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("key: name the file for the private key with --out")
	}
	pub, key, err := order.NewKey()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("key: %w", err)
	}
	if _, err := f.WriteString(order.FormatPrivate(key) + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s\nkey id %s\n\nThe private key is in %s. Put the public key above into the approval service's policy:\n\n  targets:\n    - name: <this target>\n      grantor:\n        keys: [\"%s\"]\n",
		order.FormatPublic(pub), order.KeyID(pub), *out, order.FormatPublic(pub))
	return nil
}

func loadConfig(args []string, name string) (*grantor.Config, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	path := fs.String("config", "", "the grantor's configuration file")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if *path == "" {
		return nil, fmt.Errorf("%s: name the configuration file with --config", name)
	}
	raw, err := os.ReadFile(*path)
	if err != nil {
		return nil, err
	}
	return grantor.ParseConfig(raw)
}

// privateKey reads the grantor's key from the environment or from its file. An error never
// repeats the key's text.
func privateKey(c *grantor.Config) (ed25519.PrivateKey, error) {
	text := os.Getenv("UPDS_GRANTOR_KEY")
	if text == "" {
		if c.KeyFile == "" {
			return nil, errors.New("no key: set key_file in the configuration, or UPDS_GRANTOR_KEY (upds-grantor key makes one)")
		}
		st, err := os.Stat(c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("key_file: %w", err)
		}
		// Windows has no such mode bits: every file reads as open to all there.
		if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("key_file %s can be read by others than its owner (mode %v): chmod 600", c.KeyFile, st.Mode().Perm())
		}
		raw, err := os.ReadFile(c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("key_file: %w", err)
		}
		text = string(raw)
	}
	key, err := order.ParsePrivate(strings.TrimSpace(text))
	if err != nil {
		return nil, errors.New("the grantor's key cannot be read: it is written ed25519:<32 bytes in base64>")
	}
	return key, nil
}

// check reads everything a run needs except the platform, and says what this grantor is.
func check(args []string, stdout io.Writer) error {
	c, err := loadConfig(args, "check")
	if err != nil {
		return err
	}
	key, err := privateKey(c)
	if err != nil {
		return err
	}
	trusted, err := c.Trusted()
	if err != nil {
		return err
	}
	fmt.Fprint(stdout, describe(c, key, trusted))
	return nil
}

func describe(c *grantor.Config, key ed25519.PrivateKey, trusted []ed25519.PublicKey) string {
	var b strings.Builder
	pub := key.Public().(ed25519.PublicKey)
	fmt.Fprintf(&b, "target %s on %s\n", c.Target, c.Platform)
	switch c.Platform {
	case "aws":
		fmt.Fprintf(&b, "grants to the role %s and to nothing else, in the inline policy %s (%d slot(s))\n", c.AWS.Role, c.AWS.PolicyName, c.Slots)
	case "gcp":
		fmt.Fprintf(&b, "grants to %s and to nothing else, in project %s, in the role %s (%d slot(s))\n", c.GCP.Member, c.GCP.Project, c.GCP.RoleID, c.Slots)
	case "kubernetes":
		var places []string
		if len(c.Kubernetes.Namespaces) > 0 {
			places = append(places, "in the namespaces "+strings.Join(c.Kubernetes.Namespaces, ", "))
		}
		if c.Kubernetes.Cluster {
			places = append(places, "across the cluster")
		}
		where := strings.Join(places, ", and ")
		fmt.Fprintf(&b, "grants to %s and to nothing else, %s\n", c.Kubernetes.Subject, where)
		if len(c.Kubernetes.Allow) == 0 {
			fmt.Fprintf(&b, "never grants a write on roles or bindings, nor acting as someone else\n")
		} else {
			fmt.Fprintf(&b, "also grants: %s\n", strings.Join(c.Kubernetes.Allow, ", "))
		}
	}
	if c.Ceiling == nil {
		fmt.Fprintf(&b, "has no ceiling of its own: it writes what an approved order says, under the platform's ceiling\n")
	} else {
		// Said in full, and in words that cannot be read the wrong way round: with no patterns
		// that allow, everything is allowed that is not denied.
		fmt.Fprintf(&b, "has a ceiling of its own, which no order can widen:\n")
		if len(c.Ceiling.Allow) == 0 {
			fmt.Fprintf(&b, "  allows everything that is not denied below\n")
		} else {
			fmt.Fprintf(&b, "  allows only: %s\n", strings.Join(c.Ceiling.Allow, ", "))
		}
		if len(c.Ceiling.Deny) > 0 {
			fmt.Fprintf(&b, "  never: %s\n", strings.Join(c.Ceiling.Deny, ", "))
		}
	}
	fmt.Fprintf(&b, "asks %s every %s\n", c.Broker, time.Duration(c.Poll))
	var ids []string
	for _, k := range trusted {
		ids = append(ids, order.KeyID(k))
	}
	fmt.Fprintf(&b, "carries out orders signed by key %s\n", strings.Join(ids, ", "))
	fmt.Fprintf(&b, "signs with key %s\n  %s\n", order.KeyID(pub), order.FormatPublic(pub))
	if c.State == "" {
		fmt.Fprintf(&b, "no state directory is set: run needs one, to remember what it carried out\n")
	} else {
		fmt.Fprintf(&b, "remembers what it carried out in %s\n", c.State)
	}
	return b.String()
}

func run(args []string) error {
	c, err := loadConfig(args, "run")
	if err != nil {
		return err
	}
	key, err := privateKey(c)
	if err != nil {
		return err
	}
	trusted, err := c.Trusted()
	if err != nil {
		return err
	}
	ledger, err := grantor.OpenDir(c.State)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	platform, err := platformOf(ctx, c)
	if err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	g := &grantor.Grantor{Config: c, Key: key, Trusted: trusted, Platform: platform, Ledger: ledger, Log: log}
	log.Info("started", "event", "grantor.start", "version", version, "target", c.Target, "platform", c.Platform, "broker", c.Broker,
		"key", order.KeyID(key.Public().(ed25519.PublicKey)))
	if err := g.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	log.Info("stopped", "event", "grantor.stop")
	return nil
}

// platformOf makes the client for the grantor's platform, with the credentials of the place it
// runs in: the instance's or task's role on AWS, the service account on Google Cloud.
func platformOf(ctx context.Context, c *grantor.Config) (grantor.Platform, error) {
	switch c.Platform {
	case "aws":
		cfg, err := awsconfig.LoadDefaultConfig(ctx)
		if err != nil {
			return nil, fmt.Errorf("AWS credentials: %w", err)
		}
		return grantor.OnAWS{API: &grant.AWS{IAM: iam.NewFromConfig(cfg), Now: time.Now}}, nil
	case "gcp":
		client, err := google.DefaultClient(context.Background(), "https://www.googleapis.com/auth/cloud-platform")
		if err != nil {
			return nil, fmt.Errorf("Google Cloud credentials: %w", err)
		}
		return grantor.OnGCP{API: grant.NewGCP(client)}, nil
	case "kubernetes":
		// As the service account of the pod it runs in. It reads no kubeconfig.
		return grantor.InCluster()
	}
	return nil, fmt.Errorf("platform %q", c.Platform)
}
