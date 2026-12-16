// Command upds-broker is the approval broker: the one service that may grant cloud permissions.
// Pipelines hold nothing; they send their plan here, an approver confirms the derived
// permissions on their phone, and the broker grants exactly those to the run, for a limited time.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"golang.org/x/oauth2/google"

	"github.com/Eric-Jalal/upds/internal/broker"
	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/oidc"
	"github.com/Eric-Jalal/upds/internal/registry"
	"github.com/Eric-Jalal/upds/sdk"
)

const usage = `upds-broker: approve and grant the permissions a pipeline's plan needs.

  upds-broker serve        --config broker.yaml [--listen :8080]
  upds-broker enroll-link  --config broker.yaml --approver NAME [--method passkey|totp] [--ttl 15m]
  upds-broker reset        --config broker.yaml --approver NAME
  upds-broker check        --config broker.yaml

The broker key (32 random bytes, base64; openssl rand -base64 32) comes from UPDS_BROKER_KEY.
It seals one-time code secrets and signs enrollment links.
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

func needs(cfg *broker.Config) (gcp, aws bool) {
	for _, t := range cfg.Targets {
		gcp = gcp || t.Platform == "gcp"
		aws = aws || t.Platform == "aws"
	}
	gcp = gcp || strings.HasPrefix(cfg.Store, "gs://")
	return gcp, aws
}

// service builds the service with the broker's own cloud credentials.
func service(ctx context.Context, cfg *broker.Config, log *slog.Logger) (*broker.Service, error) {
	useGCP, useAWS := needs(cfg)
	var gclient *http.Client
	var granter broker.CloudGranter
	if useGCP {
		c, err := google.DefaultClient(ctx, "https://www.googleapis.com/auth/cloud-platform")
		if err != nil {
			return nil, fmt.Errorf("Google credentials: %w", err)
		}
		gclient = c
		granter.GCP = grant.NewGCP(c)
	}
	if useAWS {
		ac, err := awsconfig.LoadDefaultConfig(ctx)
		if err != nil {
			return nil, fmt.Errorf("AWS credentials: %w", err)
		}
		granter.AWS = &grant.AWS{IAM: iam.NewFromConfig(ac), STS: sts.NewFromConfig(ac), Now: time.Now}
	}
	store, err := broker.OpenStore(cfg.Store, gclient)
	if err != nil {
		return nil, err
	}
	opts := registry.Options{}
	for _, path := range cfg.Declarations {
		st, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("declarations: %w", err)
		}
		if st.IsDir() {
			opts.UserDirs = append(opts.UserDirs, path)
			continue
		}
		ms, err := sdk.FindFile(path)
		if err != nil {
			return nil, fmt.Errorf("declarations: %w", err)
		}
		if len(ms) == 0 {
			return nil, fmt.Errorf("declarations: %s carries no UPDS bundle", path)
		}
		opts.Vendor = append(opts.Vendor, ms...)
	}
	reg, err := registry.Load(opts)
	if err != nil {
		return nil, err
	}
	verifiers := oidc.Set{}
	for _, is := range cfg.Issuers {
		verifiers[is.Issuer] = &oidc.Verifier{Issuer: is.Issuer, Audience: is.Audience, AllowHTTP: strings.HasPrefix(is.Issuer, "http://")}
	}
	svc := &broker.Service{Config: cfg, Store: store, Registry: reg, Granter: granter, Verifiers: verifiers, Log: log}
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
	warnCustomRoles(ctx, cfg, svc, log)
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
	log.Info("listening", "event", "broker.start", "addr", *listen, "url", cfg.PublicURL, "targets", len(cfg.Targets))
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return hs.Shutdown(shut)
}

// warnCustomRoles logs every custom role of a target project that is not a upds role: the broker
// can write custom roles (Google Cloud cannot limit that to some of them), so those roles are
// within its reach.
func warnCustomRoles(ctx context.Context, cfg *broker.Config, svc *broker.Service, log *slog.Logger) {
	g, ok := svc.Granter.(broker.CloudGranter)
	if !ok || g.GCP == nil {
		return
	}
	seen := map[string]bool{}
	for _, t := range cfg.Targets {
		if t.GCP == nil || seen[t.GCP.Project] {
			continue
		}
		seen[t.GCP.Project] = true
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
		approver = fs.String("approver", "", "approver name from the configuration")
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
	known := false
	for _, a := range cfg.Approvers {
		known = known || a.Name == *approver
	}
	if !known {
		return fmt.Errorf("--approver %q is not in the configuration", *approver)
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
	var gclient *http.Client
	if strings.HasPrefix(cfg.Store, "gs://") {
		if gclient, err = google.DefaultClient(ctx, "https://www.googleapis.com/auth/devstorage.read_write"); err != nil {
			return err
		}
	}
	store, err := broker.OpenStore(cfg.Store, gclient)
	if err != nil {
		return err
	}
	if err := broker.ResetApprover(ctx, store, *approver); err != nil {
		return err
	}
	fmt.Printf("%s has no enrolled passkeys or code now; send a new enrollment link.\n", *approver)
	return nil
}

func check(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	cfg, err := loadConfig(fs, args, nil)
	if err != nil {
		return err
	}
	for _, t := range cfg.Targets {
		grantee := ""
		if t.GCP != nil {
			grantee = t.GCP.Member + " via projects/" + t.GCP.Project + "/roles/" + t.GCP.RoleID
		}
		if t.AWS != nil {
			grantee = "role " + t.AWS.Role + " inline policy " + t.AWS.PolicyName
		}
		fmt.Printf("target %s (%s): %s; %d approval(s), %d when risky; ttl %s, max %s\n", t.Name, t.Platform, grantee,
			t.Approvals, t.ApprovalsRisky, time.Duration(t.TTL), time.Duration(t.MaxTTL))
	}
	fmt.Println("configuration OK")
	return nil
}
