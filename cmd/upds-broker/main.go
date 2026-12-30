// Command upds-broker is the approval broker: the one service that may grant cloud permissions.
// Pipelines hold nothing; they send their plan here, an approver confirms the derived
// permissions on their phone, and the broker grants exactly those to the run, for a limited time.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"golang.org/x/oauth2/google"

	"github.com/Eric-Jalal/upds/internal/broker"
	"github.com/Eric-Jalal/upds/internal/github"
	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/oidc"
	"github.com/Eric-Jalal/upds/internal/order"
	"github.com/Eric-Jalal/upds/internal/registry"
	"github.com/Eric-Jalal/upds/sdk"
)

const usage = `upds-broker: approve and grant the permissions a pipeline's plan needs.

  upds-broker serve        --config broker.yaml [--listen :8080]
  upds-broker enroll-link  --config broker.yaml --approver NAME [--method passkey|totp] [--ttl 15m]
  upds-broker reset        --config broker.yaml --approver NAME
  upds-broker check        --config broker.yaml
  upds-broker policy init  --config broker.yaml --file policy.yaml --reason TEXT [--repo O/R --commit SHA --path P]
  upds-broker policy set   --config broker.yaml --file policy.yaml --reason TEXT [--repo O/R --commit SHA --path P]
  upds-broker policy show  --config broker.yaml
  upds-broker policy check --file policy.yaml

With "policy: store" in the configuration, approvers and targets live in the store. "policy init"
writes the first version; after that a pipeline proposes changes (upds policy propose) and the
policy's admins approve them on their phones, with no restart. "policy set" writes a version
without approvals, with your own access to the store: for when no admin can approve.

  upds-broker repeats      --config broker.yaml --target NAME [--within 24h,168h,720h] [--days 30] [--json]

"repeats" counts, from the requests the broker keeps, how many applies of a target a
"repeat_within" of each given time would have granted without a person. It changes nothing, and
works whether the rule is on or off: for deciding whether to turn it on, and for how long.

  upds-broker order-key

A target with "grantor:" in the policy is granted by its own grantor (upds-grantor), which runs
beside the account, project or cluster. The broker then needs no credentials for that target: it
signs a grant order and waits for the grantor's receipt. "order-key" prints the public key the
orders are signed with.

The broker key (32 random bytes, base64; openssl rand -base64 32) comes from UPDS_BROKER_KEY.
It seals one-time code secrets, signs enrollment links, and the key for grant orders follows
from it.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "enroll-link":
		err = enrollLink(os.Args[2:])
	case "reset":
		err = reset(os.Args[2:])
	case "check":
		err = check(os.Args[2:])
	case "policy":
		err = policyCmd(os.Args[2:])
	case "order-key":
		err = orderKey(os.Args[2:])
	case "repeats":
		err = repeats(os.Args[2:], os.Stdout)
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "upds-broker:", err)
		os.Exit(1)
	}
}

func logger() *slog.Logger {
	// Cloud Logging reads "severity" and "message".
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		switch a.Key {
		case slog.LevelKey:
			a.Key = "severity"
		case slog.MessageKey:
			a.Key = "message"
		}
		return a
	}}))
}

func loadConfig(fs *flag.FlagSet, args []string, extra func()) (*broker.Config, error) {
	path := fs.String("config", "broker.yaml", "configuration file")
	if extra != nil {
		extra()
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return broker.LoadConfig(*path)
}

func keys() (*broker.Keys, error) {
	v := os.Getenv("UPDS_BROKER_KEY")
	if v == "" {
		return nil, errors.New("UPDS_BROKER_KEY is not set")
	}
	return broker.NewKeys(v)
}

// clouds makes the broker's cloud clients on first use: with the policy in the store, the
// platforms its targets use are known only when they are asked for.
type clouds struct {
	mu  sync.Mutex
	g   broker.CloudGranter
	gcp *http.Client
}

func (c *clouds) googleClient() (*http.Client, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gcp == nil {
		// The client outlives any one request: its token refreshes use a background context.
		cl, err := google.DefaultClient(context.Background(), "https://www.googleapis.com/auth/cloud-platform")
		if err != nil {
			return nil, fmt.Errorf("Google credentials: %w", err)
		}
		c.gcp = cl
	}
	return c.gcp, nil
}

// granter returns a granter that can act on a platform.
func (c *clouds) granter(platform string) (broker.CloudGranter, error) {
	switch platform {
	case "gcp":
		cl, err := c.googleClient()
		if err != nil {
			return broker.CloudGranter{}, err
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.g.GCP == nil {
			c.g.GCP = grant.NewGCP(cl)
		}
	case "aws":
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.g.AWS == nil {
			ac, err := awsconfig.LoadDefaultConfig(context.Background())
			if err != nil {
				return broker.CloudGranter{}, fmt.Errorf("AWS credentials: %w", err)
			}
			c.g.AWS = &grant.AWS{IAM: iam.NewFromConfig(ac), STS: sts.NewFromConfig(ac), Now: time.Now}
		}
	default:
		return broker.CloudGranter{}, fmt.Errorf("platform %q", platform)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.g, nil
}

// Grant implements broker.Granter.
func (c *clouds) Grant(ctx context.Context, t *broker.Target, r *broker.Request) (*grant.Record, error) {
	g, err := c.granter(t.Platform)
	if err != nil {
		return nil, err
	}
	return g.Grant(ctx, t, r)
}

// Revoke implements broker.Granter.
func (c *clouds) Revoke(ctx context.Context, rec *grant.Record) error {
	g, err := c.granter(rec.Platform)
	if err != nil {
		return err
	}
	return g.Revoke(ctx, rec)
}

// openStore opens the configured store, with Google credentials for Cloud Storage.
func openStore(cfg *broker.Config, c *clouds) (broker.Store, error) {
	var gclient *http.Client
	if strings.HasPrefix(cfg.Store, "gs://") {
		cl, err := c.googleClient()
		if err != nil {
			return nil, err
		}
		gclient = cl
	}
	return broker.OpenStore(cfg.Store, gclient)
}

// declared reads the declarations the configuration names beyond the built-in catalog:
// directories of the operator's own manifests, and bundles or provider binaries.
func declared(list []broker.Declaration, log *slog.Logger) (registry.Options, error) {
	opts := registry.Options{}
	for _, d := range list {
		st, err := os.Stat(d.Path)
		if err != nil {
			return opts, fmt.Errorf("declarations: %w", err)
		}
		if st.IsDir() {
			if d.Provider != "" {
				return opts, fmt.Errorf("declarations: %s is a directory of manifests: those are the operator's own and belong to no provider", d.Path)
			}
			opts.UserDirs = append(opts.UserDirs, d.Path)
			continue
		}
		ms, err := sdk.FindFile(d.Path)
		if err != nil {
			return opts, fmt.Errorf("declarations: %s: %w", d.Path, err)
		}
		if len(ms) == 0 {
			return opts, fmt.Errorf("declarations: %s carries no UPDS bundle", d.Path)
		}
		// Which provider the file belongs to is not the file's to say: a bundle that names
		// another provider would change what is asked for that provider's resources.
		known := d.Provider
		if known == "" {
			known = sdk.InstalledAs(d.Path)
		}
		if err := sdk.SpeaksFor(ms, known); err != nil {
			return opts, fmt.Errorf("declarations: %s: %w", d.Path, err)
		}
		if known == "" {
			log.Warn("declarations are taken by the file's own word for which provider it is. Give its provider in the configuration to hold it to that",
				"event", "declarations.unpinned", "path", d.Path, "provider", sdk.Provider(ms))
		}
		opts.Vendor = append(opts.Vendor, ms...)
	}
	return opts, nil
}

// service builds the service with the broker's own cloud credentials.
func service(ctx context.Context, cfg *broker.Config, log *slog.Logger) (*broker.Service, error) {
	c := &clouds{}
	store, err := openStore(cfg, c)
	if err != nil {
		return nil, err
	}
	opts, err := declared(cfg.Declarations, log)
	if err != nil {
		return nil, err
	}
	reg, err := registry.Load(opts)
	if err != nil {
		return nil, err
	}
	verifiers := oidc.Set{}
	for _, is := range cfg.Issuers {
		verifiers[is.Issuer] = &oidc.Verifier{Issuer: is.Issuer, Audience: is.Audience, AllowHTTP: strings.HasPrefix(is.Issuer, "http://")}
	}
	// Targets with a grantor of their own get a signed grant order. The others are granted with
	// the broker's own credentials, which are asked for only when such a target is used.
	orders := &broker.OrderGranter{Cloud: c, Store: store, Issuer: cfg.PublicURL}
	// A broker key that is set and cannot be read is an error here, not later, when the first
	// approved request finds no key to sign its order with. One that is not set at all leaves
	// the commands that need none working.
	if os.Getenv("UPDS_BROKER_KEY") != "" {
		k, err := keys()
		if err != nil {
			return nil, fmt.Errorf("UPDS_BROKER_KEY: %w", err)
		}
		orders.Key = k.OrderKey()
	}
	svc := &broker.Service{Config: cfg, Store: store, Registry: reg, Granter: orders, Verifiers: verifiers, Log: log}
	if cfg.GitHub != nil {
		app, err := githubApp(cfg.GitHub)
		if err != nil {
			return nil, err
		}
		svc.Teams = app
		svc.Changes = app
		if cfg.GitHub.Webhook {
			// The app is asked about the jobs GitHub holds, and answers.
			svc.Deployments = app
		}
	}
	n := &broker.Notifier{Config: cfg.Notify, Log: log, ApproveURL: svc.ApproveURL}
	svc.Notify = n.Send
	return svc, nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	var listen *string
	cfg, err := loadConfig(fs, args, func() {
		def := ":8080"
		if p := os.Getenv("PORT"); p != "" {
			def = ":" + p
		}
		listen = fs.String("listen", def, "address to listen on (PORT is honoured)")
	})
	if err != nil {
		return err
	}
	k, err := keys()
	if err != nil {
		return err
	}
	log := logger()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	svc, err := service(ctx, cfg, log)
	if err != nil {
		return err
	}
	srv, err := broker.NewServer(svc, k)
	if err != nil {
		return err
	}
	if app, ok := svc.Teams.(*github.App); ok {
		srv.SignIn = app
	}
	if cfg.GitHub != nil && cfg.GitHub.Webhook {
		secret, err := webhookSecret()
		if err != nil {
			return err
		}
		srv.WebhookSecret = secret
	}
	targets := 0
	if p, err := svc.Policy(ctx); err != nil {
		if cfg.InStore() {
			log.Warn("no policy in force yet: requests are refused until upds-broker policy init", "event", "broker.no_policy", "error", err.Error())
		} else {
			return err
		}
	} else {
		targets = len(p.Targets)
		if err := checkClouds(svc, p); err != nil {
			if !cfg.InStore() {
				return err
			}
			log.Warn("cloud credentials", "event", "broker.credentials", "error", err.Error())
		}
		warnCustomRoles(ctx, p, svc, log)
		for _, slip := range svc.CeilingSlips(p) {
			log.Warn("a ceiling pattern matches nothing", "event", "ceiling.unmatched", "warning", slip)
		}
		for _, t := range p.Targets {
			for _, note := range t.ExtraNotes() {
				log.Warn("an extra permission of a target", "event", "policy.extra", "target", t.Name, "warning", note)
			}
			if t.Gate != nil && svc.Deployments == nil {
				// The policy in the store has a gate, and this service was started without
				// GitHub's events. A policy with a gate is not taken then, but one that was
				// taken before still stands.
				log.Warn("a target has a gate, and this service takes no events from GitHub (github: webhook is off): requests for the gate are refused", "event", "gate.off", "target", t.Name, "environment", t.Gate.Environment)
			}
		}
	}
	warnGitHubApp(ctx, cfg, svc, log)
	go func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			if err := svc.Sweep(ctx); err != nil {
				log.Error("sweep", "event", "sweep.failed", "error", err.Error())
			}
			srv.SweepCeremonies(ctx)
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	hs := &http.Server{Addr: *listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 2 * time.Minute, WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	log.Info("listening", "event", "broker.start", "addr", *listen, "url", cfg.PublicURL, "policy", cfg.PolicyIn, "targets", targets)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return hs.Shutdown(shut)
}

// webhookSecret is the secret GitHub signs the app's events with, from the environment. A short
// one is refused: whoever can guess it can make the service call GitHub at will.
func webhookSecret() ([]byte, error) {
	secret := os.Getenv("UPDS_GITHUB_WEBHOOK_SECRET")
	if len(secret) < 16 {
		return nil, errors.New("github: webhook is on, so UPDS_GITHUB_WEBHOOK_SECRET is required: the secret of the app's webhook, 16 characters or more (openssl rand -hex 32)")
	}
	return []byte(secret), nil
}

// githubApp builds the GitHub App client from the configuration and its secrets in the
// environment.
func githubApp(g *broker.GitHubConfig) (*github.App, error) {
	pemKey, secret := os.Getenv("UPDS_GITHUB_APP_KEY"), os.Getenv("UPDS_GITHUB_CLIENT_SECRET")
	if pemKey == "" || secret == "" {
		return nil, errors.New("github: UPDS_GITHUB_APP_KEY (the app's private key, PEM) and UPDS_GITHUB_CLIENT_SECRET are required")
	}
	key, err := github.ParseKey([]byte(pemKey))
	if err != nil {
		return nil, err
	}
	return &github.App{ID: g.AppID, InstallationID: g.InstallationID, Key: key, ClientID: g.ClientID, ClientSecret: secret,
		API: g.API, Web: g.Web}, nil
}

// warnGitHubApp logs what the GitHub App's installation lacks: Members: read for approver teams,
// Contents: read and Pull requests: read for checking who changed a policy proposal (without
// them, proposals from its GitHub are refused).
func warnGitHubApp(ctx context.Context, cfg *broker.Config, svc *broker.Service, log *slog.Logger) {
	app, ok := svc.Teams.(*github.App)
	if !ok {
		return
	}
	perms, events, err := app.Setup(ctx)
	if err != nil {
		log.Warn("cannot read the GitHub App's permissions", "event", "github.permissions", "error", err.Error())
		return
	}
	for _, need := range []struct{ perm, why string }{
		{"members", "approver teams cannot be read"},
		{"contents", "policy proposals from GitHub are refused: the history of the policy file cannot be read"},
		{"pull_requests", "policy proposals from GitHub are refused: who opened the pull requests cannot be read"},
	} {
		if perms[need.perm] != "read" && perms[need.perm] != "write" {
			log.Warn("the GitHub App lacks a permission", "event", "github.permissions", "permission", need.perm+": read", "effect", need.why)
		}
	}
	if cfg.GitHub == nil || !cfg.GitHub.Webhook {
		return
	}
	// For a gate: the app answers GitHub about the jobs it holds, and is asked by an event.
	if perms["deployments"] != "write" {
		log.Warn("the GitHub App lacks a permission", "event", "github.permissions", "permission", "deployments: write", "effect", "a job held at a gate cannot be started or rejected")
	}
	if perms["actions"] != "read" && perms["actions"] != "write" {
		log.Warn("the GitHub App lacks a permission", "event", "github.permissions", "permission", "actions: read", "effect", "GitHub asks for it of an app that is a deployment protection rule")
	}
	if !slices.Contains(events, "deployment_protection_rule") {
		log.Warn("the GitHub App is not subscribed to an event", "event", "github.events", "subscribe", "deployment_protection_rule",
			"effect", "GitHub does not ask about the jobs it holds at a gate, and they wait for good")
	}
}

// cloudsOf returns the broker's own cloud clients, behind the granter that issues grant orders.
func cloudsOf(svc *broker.Service) *clouds {
	switch g := svc.Granter.(type) {
	case *clouds:
		return g
	case *broker.OrderGranter:
		c, _ := g.Cloud.(*clouds)
		return c
	}
	return nil
}

// orderKey prints the public key the broker signs grant orders with.
func orderKey(args []string) error {
	k, err := keys()
	if err != nil {
		return err
	}
	pub := k.OrderKey().Public().(ed25519.PublicKey)
	fmt.Printf("%s\nkey id %s\n\nGive it to each grantor as broker_key. It follows from UPDS_BROKER_KEY and changes when that does.\n",
		order.FormatPublic(pub), order.KeyID(pub))
	return nil
}

// checkClouds makes the cloud clients the policy's targets need, so missing credentials show at
// start.
func checkClouds(svc *broker.Service, p *broker.Policy) error {
	c := cloudsOf(svc)
	if c == nil {
		return nil
	}
	for _, t := range p.Targets {
		if t.Grantor != nil {
			// The target's own grantor writes its grants. The broker needs a key to sign the
			// orders with, and no credentials.
			if og, ok := svc.Granter.(*broker.OrderGranter); ok && len(og.Key) == 0 {
				return fmt.Errorf("target %s has a grantor, and UPDS_BROKER_KEY is not set: grant orders cannot be signed", t.Name)
			}
			continue
		}
		if _, err := c.granter(t.Platform); err != nil {
			return fmt.Errorf("target %s: %w", t.Name, err)
		}
	}
	return nil
}

// warnCustomRoles logs every custom role of a target project that is not a upds role: the broker
// can write custom roles (Google Cloud cannot limit that to some of them), so those roles are
// within its reach.
func warnCustomRoles(ctx context.Context, p *broker.Policy, svc *broker.Service, log *slog.Logger) {
	c := cloudsOf(svc)
	if c == nil {
		return
	}
	seen := map[string]bool{}
	for _, t := range p.Targets {
		if t.GCP == nil || t.Grantor != nil || seen[t.GCP.Project] {
			continue
		}
		seen[t.GCP.Project] = true
		g, err := c.granter("gcp")
		if err != nil {
			return
		}
		names, err := g.GCP.CustomRoles(ctx, t.GCP.Project)
		if err != nil {
			log.Warn("could not list custom roles", "event", "broker.custom_roles", "project", t.GCP.Project, "error", err.Error())
			continue
		}
		var others []string
		for _, n := range names {
			if !strings.HasPrefix(n, "projects/"+t.GCP.Project+"/roles/upds_") {
				others = append(others, n)
			}
		}
		if len(others) > 0 {
			log.Warn("the broker can edit these custom roles; move them to organization level or another project",
				"event", "broker.custom_roles", "project", t.GCP.Project, "roles", others)
		}
	}
}

func enrollLink(args []string) error {
	fs := flag.NewFlagSet("enroll-link", flag.ExitOnError)
	var approver, method *string
	var ttl *time.Duration
	cfg, err := loadConfig(fs, args, func() {
		approver = fs.String("approver", "", "approver name from the policy, or an enrolled member of its teams")
		method = fs.String("method", "passkey", "passkey or totp")
		ttl = fs.Duration("ttl", 15*time.Minute, "how long the link works")
	})
	if err != nil {
		return err
	}
	k, err := keys()
	if err != nil {
		return err
	}
	p, err := policyOf(context.Background(), cfg)
	if err != nil {
		return err
	}
	if p.Approver(*approver) == nil {
		// A member of an approver team who enrolled by signing in: the link adds a device, and
		// the broker checks the team when it is used.
		store, err := openStore(cfg, &clouds{})
		if err != nil {
			return err
		}
		login, err := broker.GitHubLoginOf(context.Background(), store, *approver)
		if err != nil {
			return err
		}
		if login == "" || len(p.Teams) == 0 {
			return fmt.Errorf("--approver %q is not an approver of the policy in force (version %d), nor an enrolled member of its teams", *approver, p.Version)
		}
		fmt.Fprintf(os.Stderr, "%s is GitHub user %s, an approver while in one of the teams %s: the link is checked when it is used.\n",
			*approver, login, strings.Join(p.Teams, ", "))
	}
	if *method != "passkey" && *method != "totp" {
		return fmt.Errorf("--method %q: passkey or totp", *method)
	}
	if *ttl <= 0 || *ttl > 24*time.Hour {
		return errors.New("--ttl: up to 24h")
	}
	tok := k.EnrollToken(broker.Enrollment{Approver: *approver, Method: *method, Expires: time.Now().Add(*ttl).UTC(), Nonce: broker.NewNonce()})
	fmt.Println(cfg.PublicURL + "/enroll?t=" + tok)
	fmt.Fprintf(os.Stderr, "Open it on %s's phone within %s. It works once.\n", *approver, *ttl)
	return nil
}

func reset(args []string) error {
	fs := flag.NewFlagSet("reset", flag.ExitOnError)
	var approver *string
	cfg, err := loadConfig(fs, args, func() { approver = fs.String("approver", "", "approver whose passkeys and code to remove") })
	if err != nil {
		return err
	}
	ctx := context.Background()
	store, err := openStore(cfg, &clouds{})
	if err != nil {
		return err
	}
	if err := broker.ResetApprover(ctx, store, *approver); err != nil {
		return err
	}
	fmt.Printf("%s has no enrolled passkeys or code now; send a new enrollment link.\n", *approver)
	return nil
}

// policyOf returns the policy in force: the file's, or the store's current version.
func policyOf(ctx context.Context, cfg *broker.Config) (*broker.Policy, error) {
	if !cfg.InStore() {
		return &cfg.Policy, nil
	}
	store, err := openStore(cfg, &clouds{})
	if err != nil {
		return nil, err
	}
	svc := &broker.Service{Config: cfg, Store: store}
	return svc.Policy(ctx)
}

func check(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	cfg, err := loadConfig(fs, args, nil)
	if err != nil {
		return err
	}
	if cfg.InStore() {
		fmt.Println("configuration OK; approvers and targets live in the store (upds-broker policy show)")
		return nil
	}
	describe(&cfg.Policy)
	fmt.Println("configuration OK")
	return nil
}

// describe prints what a policy grants and who approves.
func describe(p *broker.Policy) {
	if len(p.Teams) > 0 {
		fmt.Printf("approver teams (GitHub): %s\n", strings.Join(p.Teams, ", "))
	}
	for _, t := range p.Targets {
		if t.Platform == "gcp" {
			fmt.Printf("Google's table of what a custom role can hold: %d permissions, read %s\n", grant.GCPListed(), grant.GCPSupportRead())
			break
		}
	}
	for _, t := range p.Targets {
		grantee := ""
		if t.GCP != nil {
			grantee = t.GCP.Member + " via projects/" + t.GCP.Project + "/roles/" + t.GCP.RoleID
		}
		if t.AWS != nil {
			grantee = "role " + t.AWS.Role + " inline policy " + t.AWS.PolicyName
		}
		if t.Platform == "kubernetes" && t.Kubernetes != nil {
			grantee = "subject " + t.Kubernetes.Subject + ", written by the cluster's own grantor"
		}
		fmt.Printf("target %s (%s): %s; %d approval(s), %d when risky; ttl %s, max %s\n", t.Name, t.Platform, grantee,
			t.Approvals, t.ApprovalsRisky, time.Duration(t.TTL), time.Duration(t.MaxTTL))
		if t.RepeatWithin > 0 {
			fmt.Printf("  no person is asked for what people approved within the last %s (repeat_within), unless it is risky or destroys\n", time.Duration(t.RepeatWithin))
		}
		if t.Gate != nil {
			fmt.Printf("  the job that applies is held by GitHub at the environment %s of %s until the grant is made (gate)\n", t.Gate.Environment, t.Claims["repository"])
		}
		for _, note := range t.ExtraNotes() {
			fmt.Println("  warning: " + note)
		}
	}
	if a := p.Admins; a != nil {
		who := strings.Join(a.Approvers, ", ")
		if who == "" {
			who = "every approver"
		}
		claims := make([]string, 0, len(a.Proposers))
		for k, v := range a.Proposers {
			claims = append(claims, k+" = "+v)
		}
		sort.Strings(claims)
		fmt.Printf("policy changes: %d approval(s) of %s, proposed by pipelines with %s\n", a.Approvals, who, strings.Join(claims, ", "))
		if len(a.Proposers) == 0 {
			fmt.Println("  no proposers: only upds-broker policy set can change it")
		}
	}
}

// repeats prints what the repeat rule would have done on a target, counted from the requests
// the broker keeps.
func repeats(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("repeats", flag.ExitOnError)
	var target, within *string
	var days *int
	var asJSON *bool
	cfg, err := loadConfig(fs, args, func() {
		target = fs.String("target", "", "the target to count for")
		within = fs.String("within", "24h,168h,720h", "values of repeat_within to count for, with commas between them")
		days = fs.Int("days", 30, "count the requests made in this many days")
		asJSON = fs.Bool("json", false, "print the report as JSON")
	})
	if err != nil {
		return err
	}
	if *target == "" {
		return errors.New("repeats: name the target with --target")
	}
	windows, err := repeatWindows(*within)
	if err != nil {
		return err
	}
	if *days < 1 || *days > 3650 {
		return errors.New("repeats: --days is between 1 and 3650")
	}
	ctx := context.Background()
	store, err := openStore(cfg, &clouds{})
	if err != nil {
		return err
	}
	svc := &broker.Service{Config: cfg, Store: store, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	p, err := svc.Policy(ctx)
	if err != nil {
		return err
	}
	rep, err := svc.RepeatReport(ctx, p, *target, windows, time.Now().UTC().AddDate(0, 0, -*days))
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	printRepeats(out, rep, *days, p.Target(*target))
	return nil
}

// repeatWindows reads the values of repeat_within to count for: each a time a target may set,
// each once.
func repeatWindows(text string) ([]time.Duration, error) {
	var out []time.Duration
	for _, part := range strings.Split(text, ",") {
		d, err := time.ParseDuration(strings.TrimSpace(part))
		if err != nil || d < time.Hour || d > broker.MaxRepeat {
			return nil, fmt.Errorf("repeats: --within %q: each value is a time between 1h and %s, such as 168h", part, broker.MaxRepeat)
		}
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	return out, nil
}

// printRepeats writes the report for a person.
func printRepeats(out io.Writer, rep *broker.RepeatReport, days int, t *broker.Target) {
	fmt.Fprintf(out, "target %s, requests made in the last %d days (since %s UTC):\n", rep.Target, days, rep.Since.Format("2006-01-02 15:04"))
	fmt.Fprintf(out, "  %d applies were granted, %d of them with nothing risky and nothing destroyed\n", rep.Applies, rep.Plain)
	if rep.Unread > 0 {
		fmt.Fprintf(out, "  %d stored requests cannot be read as requests and are left out\n", rep.Unread)
	}
	if rep.Applies == 0 {
		fmt.Fprintln(out, "  nothing to count")
		return
	}
	for _, w := range rep.Windows {
		fmt.Fprintf(out, "  repeat_within %s: %d granted without a person (%d %%), %d still asked for\n", w.Within, w.Repeats, 100*w.Repeats/rep.Applies, w.Asked)
	}
	now := "off"
	if t != nil && t.RepeatWithin > 0 {
		now = time.Duration(t.RepeatWithin).String()
	}
	fmt.Fprintf(out, "The target's repeat_within is %s today. Counted as the rule itself works, from the requests the\n", now)
	fmt.Fprintln(out, "broker keeps. The rule never decides a risky or a destroying apply: those are among the ones still")
	fmt.Fprintln(out, "asked for. Approvers are taken as they were: whether each is still one today is not asked.")
	if rep.NoClaimsDigest > 0 {
		fmt.Fprintf(out, "%d applies were stored before the broker kept a digest of the token's claims. Which pipeline they are\n", rep.NoClaimsDigest)
		fmt.Fprintln(out, "of is told by the claims as the request keeps them, which is less exact than the rule is today.")
	}
}

func policyCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("policy: init, set, show or check")
	}
	sub, args := args[0], args[1:]
	fs := flag.NewFlagSet("policy "+sub, flag.ExitOnError)
	file := fs.String("file", "", "policy file (YAML)")
	reason := fs.String("reason", "", "why: kept with the version")
	repo := fs.String("repo", "", "where the file is in git (owner/repo), with --commit and --path: the next proposal is checked for who changed it since")
	commit := fs.String("commit", "", "the commit the file's text is from (full SHA)")
	path := fs.String("path", "", "the file's path in the repository")
	if sub == "check" {
		if err := fs.Parse(args); err != nil {
			return err
		}
		raw, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		p, err := broker.ParsePolicy(raw)
		if err != nil {
			return err
		}
		describe(p)
		fmt.Println("policy OK")
		return nil
	}
	cfg, err := loadConfig(fs, args, nil)
	if err != nil {
		return err
	}
	if !cfg.InStore() {
		return errors.New("the configuration keeps its policy in the file (policy: file): edit it there")
	}
	ctx := context.Background()
	store, err := openStore(cfg, &clouds{})
	if err != nil {
		return err
	}
	switch sub {
	case "show":
		rec, err := broker.CurrentPolicy(ctx, store)
		if errors.Is(err, broker.ErrNotFound) {
			return errors.New("no policy yet: upds-broker policy init")
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "version %d, set %s by %s (%s)\n", rec.Version, rec.At.Format(time.RFC3339), strings.Join(rec.By, ", "), rec.Source)
		fmt.Print(rec.YAML)
		return nil
	case "init", "set":
		raw, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		p, err := broker.ParsePolicy(raw)
		if err != nil {
			return err
		}
		if err := cfg.Accepts(p); err != nil {
			return err
		}
		rec, err := broker.SetPolicy(ctx, store, raw, *reason, time.Now(), sub == "init", *repo, *commit, *path)
		if err != nil {
			return err
		}
		fmt.Printf("policy version %d is in force\n", rec.Version)
		return nil
	}
	return fmt.Errorf("policy %q: init, set, show or check", sub)
}
