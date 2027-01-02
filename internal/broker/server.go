package broker

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/Eric-Jalal/upds/internal/derive"
	"github.com/Eric-Jalal/upds/internal/github"
	"github.com/Eric-Jalal/upds/internal/policy"
	"github.com/Eric-Jalal/upds/internal/totp"
)

//go:embed web
var webFiles embed.FS

// Server serves the pipeline API, the approval pages and enrollment.
type Server struct {
	Svc  *Service
	Keys *Keys
	// SignIn, when set, lets approvers enroll by signing in with GitHub.
	SignIn SignIn
	// WebhookSecret is the secret GitHub signs the events of the broker's GitHub App with.
	// Without it the service takes no events, and no target can have a gate.
	WebhookSecret []byte
	wa            *webauthn.WebAuthn
	tmpl          *template.Template
}

// NewServer prepares the HTTP side of a service.
func NewServer(svc *Service, keys *Keys) (*Server, error) {
	u, err := url.Parse(svc.Config.PublicURL)
	if err != nil {
		return nil, err
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID: u.Hostname(), RPDisplayName: "upds approvals", RPOrigins: []string{svc.Config.PublicURL},
	})
	if err != nil {
		return nil, err
	}
	tmpl, err := template.New("").Funcs(template.FuncMap{
		"short": func(s string) string {
			if len(s) > 12 {
				return s[:12]
			}
			return s
		},
		"when": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
		"dur":  func(sec int64) string { return human(time.Duration(sec) * time.Second) },
		"left": func(t time.Time) string {
			d := time.Until(t).Round(time.Minute)
			if d <= 0 {
				return "no time"
			}
			return human(d)
		},
		// dots lets long permission names wrap after a dot rather than inside a word.
		"dots": func(s string) template.HTML {
			parts := strings.Split(s, ".")
			for i := range parts {
				parts[i] = template.HTMLEscapeString(parts[i])
			}
			return template.HTML(strings.Join(parts, ".<wbr>"))
		},
		"plural": plural,
		"next":   func(n int) int { return n + 1 },
		// diffClass names the style of a line of a policy comparison.
		"diffClass": func(op string) string {
			switch op {
			case "+":
				return "add"
			case "-":
				return "del"
			case "~":
				return "skip"
			}
			return "keep"
		},
	}).ParseFS(webFiles, "web/*.html")
	if err != nil {
		return nil, err
	}
	return &Server{Svc: svc, Keys: keys, wa: wa, tmpl: tmpl}, nil
}

// span writes a longer length of time: whole days as days.
func span(d time.Duration) string {
	if h := int(d.Hours()); h >= 48 && h%24 == 0 && d == time.Duration(h)*time.Hour {
		return fmt.Sprintf("%d days", h/24)
	}
	return human(d)
}

// policySpace is what the page says where an AWS grant takes more than its share.
type policySpace struct {
	Chars, Limit string
	Slots        int
}

// thousands writes a count with a comma between its thousands: 10,240.
func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// human writes a duration for people: "30 min", "1 h 15 min".
func human(d time.Duration) string {
	d = d.Round(time.Minute)
	h, m := int(d.Hours()), int(d.Minutes())%60
	switch {
	case h == 0:
		return fmt.Sprintf("%d min", m)
	case m == 0:
		return fmt.Sprintf("%d h", h)
	}
	return fmt.Sprintf("%d h %d min", h, m)
}

// Handler returns the broker's routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	mux.HandleFunc("POST /api/v1/requests", s.apiCreate)
	mux.HandleFunc("GET /api/v1/requests/{id}", s.apiStatus)
	mux.HandleFunc("POST /api/v1/requests/{id}/done", s.apiDone)
	mux.HandleFunc("POST /api/v1/gate/claim", s.apiClaim)
	mux.HandleFunc("POST /api/v1/requests/{id}/plan", s.apiKeepPlan)
	mux.HandleFunc("GET /api/v1/requests/{id}/plan", s.apiKeptPlan)
	mux.HandleFunc("POST /api/v1/github/webhook", s.apiGitHubWebhook)
	mux.HandleFunc("POST /api/v1/sweep", s.apiSweep)
	mux.HandleFunc("POST /api/v1/policy/proposals", s.apiPropose)
	mux.HandleFunc("POST /api/v1/grantor/orders", s.apiGrantorOrders)
	mux.HandleFunc("POST /api/v1/grantor/receipts", s.apiGrantorReceipt)
	mux.HandleFunc("GET /api/v1/locks/{target}", s.apiLock)
	mux.HandleFunc("POST /api/v1/locks/{target}", s.apiLock)
	mux.HandleFunc("POST /api/v1/locks/{target}/plan", s.apiPlanFile)
	mux.HandleFunc("GET /api/v1/locks/{target}/plan", s.apiPlanFile)
	mux.HandleFunc("POST /api/v1/locks/{target}/release", s.apiLock)
	mux.HandleFunc("GET /r/{id}", s.page)
	mux.HandleFunc("POST /r/{id}/begin", s.sameOrigin(s.approveBegin))
	mux.HandleFunc("POST /r/{id}/finish", s.sameOrigin(s.approveFinish))
	mux.HandleFunc("POST /r/{id}/code", s.sameOrigin(s.approveCode))
	mux.HandleFunc("GET /enroll", s.enrollPage)
	mux.HandleFunc("POST /enroll/begin", s.sameOrigin(s.enrollBegin))
	mux.HandleFunc("POST /enroll/finish", s.sameOrigin(s.enrollFinish))
	mux.HandleFunc("GET /enroll/github", s.signInStart)
	mux.HandleFunc("GET /enroll/github/callback", s.signInCallback)
	static, _ := fs.Sub(webFiles, "web/static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	return s.headers(mux)
}

func (s *Server) headers(next http.Handler) http.Handler {
	https := strings.HasPrefix(s.Svc.Config.PublicURL, "https://")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cache-Control", "no-store")
		if https {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin refuses browser posts that do not come from the broker's own pages.
func (s *Server) sameOrigin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != s.Svc.Config.PublicURL {
			writeError(w, refuse(403, "cross-origin request refused"))
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
	var e *Error
	if errors.As(err, &e) {
		writeJSON(w, e.Status, map[string]string{"error": e.Msg})
		return
	}
	writeJSON(w, 500, map[string]string{"error": "internal error"})
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

const maxPlanBody = 64 << 20

func (s *Server) apiCreate(w http.ResponseWriter, r *http.Request) {
	tok := bearer(r)
	if tok == "" {
		writeError(w, refuse(401, "an OIDC token from the CI system is required (Authorization: Bearer)"))
		return
	}
	var in CreateInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPlanBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeError(w, refuse(400, "request body: %v", err))
		return
	}
	req, poll, err := s.Svc.Create(r.Context(), tok, in)
	if err != nil {
		s.logError(r, err)
		writeError(w, err)
		return
	}
	doc := statusDoc(s.Svc, req)
	doc["poll_token"] = poll
	writeJSON(w, http.StatusCreated, doc)
}

// apiClaim hands a run's request to the job that applies, for a target with a gate.
func (s *Server) apiClaim(w http.ResponseWriter, r *http.Request) {
	tok := bearer(r)
	if tok == "" {
		writeError(w, refuse(401, "an OIDC token from the CI system is required (Authorization: Bearer)"))
		return
	}
	var in ClaimInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeError(w, refuse(400, "request body: %v", err))
		return
	}
	req, err := s.Svc.Claim(r.Context(), tok, in)
	if err != nil {
		s.logError(r, err)
		writeError(w, err)
		return
	}
	// No poll token goes back: the job made its own up and sent its digest.
	doc := statusDoc(s.Svc, req)
	// The digest of the approved plan: a job that gets the plan from here holds it against this.
	doc["plan_sha256"] = req.PlanSHA256
	if req.PollHash != in.PollHash {
		// The job has this request already, by a token from a claim before, and that token is
		// the one it goes on with.
		doc["held_hash"] = req.PollHash
	}
	writeJSON(w, http.StatusOK, doc)
}

// apiKeepPlan takes the saved plan of a request at a gate from the job that asked, as bytes.
func (s *Server) apiKeepPlan(w http.ResponseWriter, r *http.Request) {
	id, poll := r.PathValue("id"), bearer(r)
	// The caller is checked before the body is read: an unknown caller gets nothing buffered.
	if _, err := s.Svc.ForPipeline(r.Context(), id, poll); err != nil {
		writeError(w, err)
		return
	}
	plan, err := readBody(w, r, maxPlanFile, fmt.Sprintf("the saved plan is larger than the %d MiB the approval service keeps", maxPlanFile>>20))
	if err != nil {
		writeError(w, err)
		return
	}
	if len(plan) == 0 {
		writeError(w, refuse(400, "no plan: send the saved plan as the body"))
		return
	}
	req, err := s.Svc.KeepPlan(r.Context(), s.Keys, id, poll, plan)
	if err != nil {
		s.logError(r, err)
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, statusDoc(s.Svc, req))
}

// apiKeptPlan hands the saved plan to the job that took the request over.
func (s *Server) apiKeptPlan(w http.ResponseWriter, r *http.Request) {
	plan, sum, err := s.Svc.KeptPlan(r.Context(), s.Keys, r.PathValue("id"), bearer(r))
	if err != nil {
		s.logError(r, err)
		writeError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Plan-SHA256", sum)
	w.Write(plan)
}

// readBody reads a request's body up to a limit. Only a body that is longer than the limit is
// answered as too large, in the caller's words. One that broke off on its way is said to be
// that: whoever sent it should not be told that what it sent was too much.
func readBody(w http.ResponseWriter, r *http.Request, limit int64, tooLarge string) ([]byte, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var large *http.MaxBytesError
	switch {
	case errors.As(err, &large):
		return nil, &Error{http.StatusRequestEntityTooLarge, tooLarge}
	case err != nil:
		return nil, refuse(400, "the body broke off before its end")
	}
	return body, nil
}

// sweepEvery is how often a call from outside makes the service sweep at most.
const sweepEvery = 30 * time.Second

// apiSweep sweeps, for a host that gives the service no time of its own between requests. On
// such a host the service's own clock does not tick, and what only the sweep does is not done:
// an answer to GitHub is not tried again, and a job whose request ended is not rejected. There
// something outside calls this once a minute.
//
// Anyone can call it. It does what the service does by itself once a minute, at most once in
// half a minute, and answers with nothing that tells anything.
func (s *Server) apiSweep(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 50*time.Second)
	defer cancel()
	swept, err := s.Svc.SweepIfDue(ctx, sweepEvery)
	if swept {
		s.SweepCeremonies(ctx)
	}
	if err != nil {
		s.Svc.Log.Error("sweep", "event", "sweep.failed", "error", err.Error())
		http.Error(w, "the sweep did not finish", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// maxEventBody is the largest event of GitHub the service reads. An event that asks about a
// job is a few kilobytes: it carries the repository, the deployment and the pull requests.
const maxEventBody = 1 << 20

// apiGitHubWebhook takes the events of the broker's GitHub App. It acts on one of them,
// deployment_protection_rule, by which GitHub asks about a job it holds at an environment.
//
// An event is taken only when GitHub's secret signed it. Even then it decides nothing: it says
// that a job waits, and the answer is read off the request of that run.
func (s *Server) apiGitHubWebhook(w http.ResponseWriter, r *http.Request) {
	if len(s.WebhookSecret) == 0 {
		writeError(w, refuse(404, "this approval service takes no events from GitHub"))
		return
	}
	body, err := readBody(w, r, maxEventBody, "the event is too large")
	if err != nil {
		writeError(w, err)
		return
	}
	delivery := eventText(r.Header.Get("X-GitHub-Delivery"), 64)
	if !github.Signed(s.WebhookSecret, body, r.Header.Get("X-Hub-Signature-256")) {
		s.Svc.Log.Warn("an event that the webhook's secret did not sign", "event", "gate.unsigned", "delivery", delivery)
		writeError(w, refuse(401, "the event is not signed with the webhook's secret (X-Hub-Signature-256)"))
		return
	}
	ignored := func(why string) { writeJSON(w, http.StatusOK, map[string]string{"result": "ignored", "why": why}) }
	if kind := r.Header.Get("X-GitHub-Event"); kind != "deployment_protection_rule" {
		ignored("this service acts on the event deployment_protection_rule only")
		return
	}
	var ev struct {
		Action      string `json:"action"`
		Environment string `json:"environment"`
		Event       string `json:"event"`
		SHA         string `json:"sha"`
		Ref         string `json:"ref"`
		Callback    string `json:"deployment_callback_url"`
		Deployment  *struct {
			ID int64 `json:"id"`
		} `json:"deployment"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
		Installation struct {
			ID int64 `json:"id"`
		} `json:"installation"`
	}
	// GitHub delivers a payload as JSON or as a form with the JSON in its member payload,
	// whichever the webhook is set to. The signature is over the body as it came, either way.
	payload := body
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct == "application/x-www-form-urlencoded" {
		form, err := url.ParseQuery(string(body))
		if err != nil || form.Get("payload") == "" {
			writeError(w, refuse(400, "the event is a form with no payload in it"))
			return
		}
		payload = []byte(form.Get("payload"))
	}
	if err := json.Unmarshal(payload, &ev); err != nil {
		writeError(w, refuse(400, "the event's payload is not JSON: %v", err))
		return
	}
	if ev.Action != "requested" {
		ignored("this service acts on the action requested only")
		return
	}
	asked := GateEvent{
		Delivery: delivery, Installation: ev.Installation.ID, Repository: ev.Repository.FullName, Environment: ev.Environment,
		Callback: ev.Callback, SHA: ev.SHA, Ref: ev.Ref, Event: ev.Event,
	}
	if ev.Deployment != nil {
		asked.Deployment = ev.Deployment.ID
	}
	// GitHub waits ten seconds for the answer to an event. What is not done by then is done by
	// the sweep, and what was begun is finished even if GitHub hangs up.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 8*time.Second)
	defer cancel()
	answer, err := s.Svc.GateAsked(ctx, asked)
	if err != nil {
		s.logError(r, err)
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"result": answer})
}

func (s *Server) logError(r *http.Request, err error) {
	var e *Error
	if errors.As(err, &e) && e.Status < 500 {
		return
	}
	s.Svc.Log.Error("request failed", "event", "http.error", "path", r.URL.Path, "error", err.Error())
}

// apiPropose takes a pipeline's proposal of a new policy.
func (s *Server) apiPropose(w http.ResponseWriter, r *http.Request) {
	tok := bearer(r)
	if tok == "" {
		writeError(w, refuse(401, "an OIDC token from the CI system is required (Authorization: Bearer)"))
		return
	}
	var in ProposeInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*maxPolicySize))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeError(w, refuse(400, "request body: %v", err))
		return
	}
	req, poll, err := s.Svc.Propose(r.Context(), tok, in)
	if err != nil {
		s.logError(r, err)
		writeError(w, err)
		return
	}
	if req == nil {
		p, err := s.Svc.Policy(r.Context())
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"status": "unchanged", "version": p.Version})
		return
	}
	doc := statusDoc(s.Svc, req)
	doc["poll_token"] = poll
	writeJSON(w, http.StatusCreated, doc)
}

// apiLock takes, reads, records a plan in, or releases a target's lock (the comment flow).
func (s *Server) apiLock(w http.ResponseWriter, r *http.Request) {
	tok := bearer(r)
	if tok == "" {
		writeError(w, refuse(401, "an OIDC token from the CI system is required (Authorization: Bearer)"))
		return
	}
	target := r.PathValue("target")
	ctx := r.Context()
	if r.Method == http.MethodGet {
		l, err := s.Svc.GetLock(ctx, tok, target)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"target": target, "lock": l})
		return
	}
	var in LockInput
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		writeError(w, refuse(400, "request body: %v", err))
		return
	}
	var l *Lock
	var err error
	switch {
	case strings.HasSuffix(r.URL.Path, "/release"):
		err = s.Svc.ReleaseLock(ctx, tok, target, in)
	default:
		l, err = s.Svc.TakeLock(ctx, tok, target, in)
	}
	if err != nil {
		s.logError(r, err)
		writeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"target": target, "lock": l})
}

// maxPlanFile bounds a request that keeps a saved plan (Cloud Run takes requests up to 32 MiB):
// the plan, base64, and its JSON.
const maxPlanFile = 31 << 20

// apiPlanFile keeps the saved plan /upds plan made (POST, a JSON body {plan: base64 of the plan
// file, plan_json: the plan as JSON}, with pr and head_sha in the query) and gives it back to
// /upds apply (GET, with pr).
func (s *Server) apiPlanFile(w http.ResponseWriter, r *http.Request) {
	tok := bearer(r)
	if tok == "" {
		writeError(w, refuse(401, "an OIDC token from the CI system is required (Authorization: Bearer)"))
		return
	}
	target, q, ctx := r.PathValue("target"), r.URL.Query(), r.Context()
	pr, _ := strconv.Atoi(q.Get("pr"))
	if r.Method == http.MethodGet {
		plan, sum, err := s.Svc.FetchPlan(ctx, s.Keys, tok, target, pr)
		if err != nil {
			s.logError(r, err)
			writeError(w, err)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Plan-SHA256", sum)
		w.Write(plan)
		return
	}
	in := LockInput{PR: pr, HeadSHA: q.Get("head_sha")}
	// The caller is checked before the body is read: an unknown caller gets nothing buffered.
	if err := s.Svc.MayStorePlan(ctx, tok, target, in); err != nil {
		s.logError(r, err)
		writeError(w, err)
		return
	}
	var body struct {
		Plan     []byte          `json:"plan"`
		PlanJSON json.RawMessage `json:"plan_json"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPlanFile))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeError(w, refuse(400, "request body (up to %d MiB): %v", maxPlanFile>>20, err))
		return
	}
	if len(body.Plan) == 0 || len(body.PlanJSON) == 0 {
		writeError(w, refuse(400, "want {plan, plan_json}"))
		return
	}
	l, err := s.Svc.StorePlan(ctx, s.Keys, tok, target, in, body.Plan, body.PlanJSON)
	if err != nil {
		s.logError(r, err)
		writeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"target": target, "lock": l})
}

// statusDoc is what the pipeline sees of a request.
func statusDoc(svc *Service, r *Request) map[string]any {
	if r.Kind == KindPolicy {
		return policyDoc(svc, r)
	}
	doc := map[string]any{
		"id": r.ID, "status": r.Status, "target": r.Target, "phase": r.Phase, "platform": r.Platform,
		"grantee": r.Grantee, "approve_url": svc.ApproveURL(r.ID), "permissions": r.Permissions,
		"risky": r.Risky, "approvals_needed": r.Needed, "deadline": r.Deadline, "ttl_seconds": r.TTL,
	}
	if len(r.ReportedDropped) > 0 {
		doc["reported_dropped"] = r.ReportedDropped
	}
	if r.RepeatOf != "" {
		doc["repeat_of"] = r.RepeatOf
	}
	if len(r.Unlisted) > 0 {
		doc["unlisted"] = r.Unlisted
	}
	if len(r.AboveProject) > 0 {
		doc["above_project"] = r.AboveProject
	}
	if r.PolicyChars > 0 {
		doc["policy_chars"] = r.PolicyChars
	}
	if r.PR > 0 {
		doc["pr"] = r.PR
	}
	if r.Gate != nil {
		// The job that applies waits at this GitHub environment, and takes the request over.
		doc["gate"] = map[string]any{"environment": r.Gate.Environment, "claimed": !r.Gate.Claimed.IsZero(), "plan_kept": r.Gate.PlanKept > 0}
	}
	approvals := []map[string]any{}
	for _, d := range r.Approvals {
		approvals = append(approvals, map[string]any{"approver": d.Approver, "method": d.Method, "at": d.At})
	}
	doc["approvals"] = approvals
	if r.Denial != nil {
		doc["denied_by"] = r.Denial.Approver
	}
	if r.Grant != nil {
		doc["expires"] = r.Grant.Expires
		doc["granted"] = r.Grant.Permissions
		if r.Grant.Project != "" {
			doc["project"] = r.Grant.Project
		}
		if len(r.Grant.NotGranted) > 0 {
			doc["not_granted"] = r.Grant.NotGranted
		}
	}
	if r.Error != "" {
		doc["error"] = r.Error
	}
	return doc
}

// policyDoc is what the proposing pipeline sees of its proposal.
func policyDoc(svc *Service, r *Request) map[string]any {
	doc := map[string]any{
		"id": r.ID, "kind": r.Kind, "status": r.Status, "approve_url": svc.ApproveURL(r.ID),
		"from_version": r.Policy.From, "notes": r.Policy.Notes, "approvals_needed": r.Needed, "deadline": r.Deadline,
	}
	approvals := []map[string]any{}
	for _, d := range r.Approvals {
		approvals = append(approvals, map[string]any{"approver": d.Approver, "method": d.Method, "at": d.At})
	}
	doc["approvals"] = approvals
	if r.Denial != nil {
		doc["denied_by"] = r.Denial.Approver
	}
	if r.Policy.Version > 0 {
		doc["version"] = r.Policy.Version
	}
	if r.Policy.Changes != nil {
		doc["changes"] = r.Policy.Changes
	}
	if r.Policy.Unchecked != "" {
		doc["unchecked"] = r.Policy.Unchecked
	}
	if r.Error != "" {
		doc["error"] = r.Error
	}
	if n := len(r.Events); n > 0 && Final(r.Status) {
		doc["outcome"] = r.Events[n-1].What
	}
	return doc
}

func (s *Server) apiStatus(w http.ResponseWriter, r *http.Request) {
	id, poll := r.PathValue("id"), bearer(r)
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	if wait > 25 {
		wait = 25
	}
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	for {
		req, err := s.Svc.ForPipeline(r.Context(), id, poll)
		if err != nil {
			writeError(w, err)
			return
		}
		if req.Status != StatusPending && req.Status != StatusGranting || time.Now().After(deadline) {
			writeJSON(w, 200, statusDoc(s.Svc, req))
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (s *Server) apiDone(w http.ResponseWriter, r *http.Request) {
	req, err := s.Svc.Done(r.Context(), r.PathValue("id"), bearer(r))
	if err != nil {
		s.logError(r, err)
		writeError(w, err)
		return
	}
	writeJSON(w, 200, statusDoc(s.Svc, req))
}

// apiGrantorOrders answers a grantor's signed poll with the orders that wait for it. There is no
// token to present: the signature on the poll is the grantor's proof.
func (s *Server) apiGrantorOrders(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		writeError(w, &Error{413, "the poll is too large"})
		return
	}
	orders, err := s.Svc.GrantorOrders(r.Context(), body)
	if err != nil {
		s.logError(r, err)
		writeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"orders": orders})
}

// apiGrantorReceipt takes a grantor's signed receipt for one order.
func (s *Server) apiGrantorReceipt(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
	if err != nil {
		writeError(w, &Error{413, "the receipt is too large"})
		return
	}
	if err := s.Svc.GrantorReceipt(r.Context(), body); err != nil {
		s.logError(r, err)
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ceremony is a short-lived, single-use server-side session for a passkey or code exchange.
type ceremony struct {
	Kind        string                `json:"kind"` // approve or enroll
	Request     string                `json:"request,omitempty"`
	Nonce       string                `json:"nonce,omitempty"`
	Decision    string                `json:"decision,omitempty"`
	Hash        string                `json:"hash,omitempty"`
	Approver    string                `json:"approver,omitempty"`
	Method      string                `json:"method,omitempty"`
	EnrollNonce string                `json:"enroll_nonce,omitempty"`
	Data        *webauthn.SessionData `json:"data,omitempty"`
	Secret      string                `json:"secret,omitempty"` // sealed TOTP secret being enrolled
	GitHubID    int64                 `json:"github_id,omitempty"`
	GitHubLogin string                `json:"github_login,omitempty"`
	Expires     time.Time             `json:"expires"`
	Used        bool                  `json:"used,omitempty"`
}

const ceremonyTTL = 5 * time.Minute

// The expiry leads the key, so the sweep can delete old ceremonies without reading them.
func ceremonyKey(id string) string { return "sessions/" + id + ".json" }

func (s *Server) newCeremony(ctx context.Context, c *ceremony) (string, error) {
	c.Expires = s.Svc.now().Add(ceremonyTTL)
	id := strconv.FormatInt(c.Expires.Unix(), 10) + "-" + newToken(16)
	_, err := putJSON(ctx, s.Svc.Store, ceremonyKey(id), c, "")
	return id, err
}

// takeCeremony returns a ceremony once.
func (s *Server) takeCeremony(ctx context.Context, id, kind string) (*ceremony, error) {
	exp, nonce, ok := strings.Cut(id, "-")
	if !ok || len(exp) > 12 || !idPattern(nonce) {
		return nil, refuse(400, "no such session")
	}
	var taken bool
	c, err := update(ctx, s.Svc.Store, ceremonyKey(id), func(c *ceremony) error {
		taken = c.Used
		c.Used = true
		return nil
	})
	if errors.Is(err, ErrNotFound) {
		return nil, refuse(400, "no such session")
	}
	if err != nil {
		return nil, err
	}
	if taken || c.Kind != kind || s.Svc.now().After(c.Expires) {
		return nil, refuse(400, "this session was used or has expired; reload the page")
	}
	return c, nil
}

func (s *Server) approveBegin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Decision string `json:"decision"`
		Hash     string `json:"hash"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil || (in.Decision != "approve" && in.Decision != "deny") {
		writeError(w, refuse(400, "want {decision: approve|deny, hash}"))
		return
	}
	req, err := s.Svc.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	if req.Status != StatusPending {
		writeError(w, refuse(409, "this request is %s", req.Status))
		return
	}
	if in.Hash != req.Hash {
		writeError(w, refuse(409, "the request changed since the page was loaded; reload it"))
		return
	}
	nonce := newToken(16)
	assertion, data, err := s.wa.BeginDiscoverableLogin(
		webauthn.WithChallenge(Challenge(req.Hash, in.Decision, nonce)),
		webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		writeError(w, err)
		return
	}
	id, err := s.newCeremony(r.Context(), &ceremony{Kind: "approve", Request: req.ID, Nonce: nonce, Decision: in.Decision, Hash: req.Hash, Data: data})
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"session": id, "publicKey": assertion.Response})
}

// approverByHandle finds the enrolled approver a passkey belongs to. Whether they may decide is
// checked against the policy in force when the decision is recorded.
func (s *Server) approverByHandle(ctx context.Context, handle []byte) (*Approver, error) {
	keys, err := s.Svc.Store.List(ctx, "approvers/")
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		name := strings.TrimSuffix(strings.TrimPrefix(k, "approvers/"), ".json")
		a, err := loadApprover(ctx, s.Svc.Store, name)
		if err != nil {
			return nil, err
		}
		if len(a.Handle) > 0 && bytes.Equal(a.Handle, handle) {
			return a, nil
		}
	}
	return nil, errors.New("this passkey belongs to no enrolled approver")
}

// mayDecide reports whether a person may decide on a request; a failure to tell is a no.
func (s *Server) mayDecide(ctx context.Context, p *Policy, req *Request, name string) bool {
	ok, err := s.Svc.mayDecide(ctx, p, req, name)
	return err == nil && ok
}

// verifyPasskey checks an assertion against a ceremony and returns the approver and the
// decision record with the signed evidence.
func (s *Server) verifyPasskey(ctx context.Context, c *ceremony, body []byte) (*Decision, error) {
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return nil, refuse(400, "passkey response: %v", err)
	}
	var who *Approver
	_, cred, err := s.wa.ValidatePasskeyLogin(func(rawID, handle []byte) (webauthn.User, error) {
		a, err := s.approverByHandle(ctx, handle)
		who = a
		return a, err
	}, *c.Data, parsed)
	if err != nil {
		return nil, refuse(403, "passkey not accepted: %v", describeWebAuthn(err))
	}
	if cred.Authenticator.CloneWarning {
		return nil, refuse(403, "this passkey's signature counter went backwards: it may have been copied")
	}
	err = updateApprover(ctx, s.Svc.Store, who.Name, s.Svc.now(), func(a *Approver) error {
		for i := range a.Credentials {
			if bytes.Equal(a.Credentials[i].ID, cred.ID) {
				a.Credentials[i].Authenticator.SignCount = cred.Authenticator.SignCount
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	raw := parsed.Raw.AssertionResponse
	return &Decision{Approver: who.Name, Method: "passkey", At: s.Svc.now(), Nonce: c.Nonce,
		Credential: parsed.ID, ClientData: raw.ClientDataJSON.String(), AuthData: raw.AuthenticatorData.String(), Signature: raw.Signature.String()}, nil
}

func describeWebAuthn(err error) string {
	var pe *protocol.Error
	if errors.As(err, &pe) && pe.Details != "" {
		return pe.Details
	}
	return err.Error()
}

func (s *Server) approveFinish(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		writeError(w, refuse(400, "body too large"))
		return
	}
	c, err := s.takeCeremony(r.Context(), r.URL.Query().Get("session"), "approve")
	if err != nil {
		writeError(w, err)
		return
	}
	if c.Request != r.PathValue("id") {
		writeError(w, refuse(400, "session belongs to another request"))
		return
	}
	d, err := s.verifyPasskey(r.Context(), c, body)
	if err != nil {
		s.Svc.Log.Warn("passkey refused", "event", "approval.refused", "request", c.Request, "reason", err.Error())
		writeError(w, err)
		return
	}
	req, err := s.Svc.Decide(r.Context(), c.Request, *d, c.Decision == "approve", c.Hash)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, 200, map[string]string{"status": req.Status})
}

func (s *Server) approveCode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := r.ParseForm(); err != nil {
		s.renderPage(w, r, id, 400, "bad form")
		return
	}
	name, code, decision, hash := r.PostForm.Get("approver"), r.PostForm.Get("code"), r.PostForm.Get("decision"), r.PostForm.Get("hash")
	if decision != "approve" && decision != "deny" {
		s.renderPage(w, r, id, 400, "choose approve or deny")
		return
	}
	// Everything that needs no secret is checked first, so a code is looked at (and a wrong one
	// counted) only for a pending request this approver may decide.
	req, err := s.Svc.Get(r.Context(), id)
	if err != nil {
		s.message(w, 404, "Not found", "There is no such request.")
		return
	}
	p, err := s.Svc.Policy(r.Context())
	if err != nil {
		s.renderPage(w, r, id, statusOf(err), err.Error())
		return
	}
	switch {
	case req.Status != StatusPending:
		s.renderPage(w, r, id, 409, "this request is "+req.Status)
		return
	case !s.mayDecide(r.Context(), p, req, name):
		s.renderPage(w, r, id, 403, "this approver may not decide on this request")
		return
	case req.Approved(name):
		s.renderPage(w, r, id, 409, name+" has already approved")
		return
	case req.CodeFailures[name] >= maxPerRequest:
		s.renderPage(w, r, id, 429, "too many wrong codes for "+name+" on this request; use the passkey")
		return
	}
	if err := checkCode(r.Context(), s.Svc.Store, s.Keys, name, code, s.Svc.now()); err != nil {
		if errors.Is(err, errWrongCode) {
			update(r.Context(), s.Svc.Store, "requests/"+id+".json", func(x *Request) error {
				if x.CodeFailures == nil {
					x.CodeFailures = map[string]int{}
				}
				x.CodeFailures[name]++
				return nil
			})
		}
		s.Svc.Log.Warn("code refused", "event", "approval.refused", "request", id, "approver", name, "reason", err.Error())
		s.renderPage(w, r, id, statusOf(err), err.Error())
		return
	}
	_, err = s.Svc.Decide(r.Context(), id, Decision{Approver: name, Method: "totp", At: s.Svc.now()}, decision == "approve", hash)
	if err != nil {
		s.renderPage(w, r, id, statusOf(err), err.Error())
		return
	}
	http.Redirect(w, r, "/r/"+id, http.StatusSeeOther)
}

func statusOf(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 500
}

type pageView struct {
	R         *Request
	RunURL    string
	Approvers []string
	Pending   bool
	Error     string
	Counts    []string
	Risky     []derive.Usage
	Writes    []derive.Usage
	Reads     []derive.Usage
	Codes     bool
	// Outcome is the last event of a finished request.
	Outcome string
	// PRURL links to the pull request of the comment flow.
	PRURL string
	// Standing is how long an approval of this request stands for later ones (the target's
	// repeat_within), where it would. Empty where it would not.
	Standing string
	// Listed is the day Google's table of permissions was read, for the request's unlisted names.
	Listed string
	// Space is set where an AWS grant takes more than its share of the room a role has for
	// inline policies.
	Space *policySpace
	// Reported is what the runner said about the run, in a fixed order.
	Reported []reportedDetail
}

// reportedDetail is one thing a runner said about its run, for the approval page. Address is
// where the pull request's link goes, written out, so that the approver sees it before following
// it.
type reportedDetail struct{ Label, Value, URL, Address string }

// The words the page uses for what a runner reports.
var reportedLabels = map[string]string{
	"pull_request": "pull request", "commit": "commit", "branch": "branch", "commenter": "started by", "author": "pull request by",
	"repository": "repository", "project": "project", "workspace": "workspace", "runner": "runner",
}

// reportedLine is what a runner reported, in one line, for the log.
func reportedLine(r *Request) string {
	var parts []string
	for _, d := range reportedView(r) {
		parts = append(parts, d.Label+" "+d.Value)
	}
	return strings.Join(parts, ", ")
}

// plainName is a name with nothing in it a chat program would turn into a link.
var plainName = regexp.MustCompile(`^[A-Za-z0-9_-]+(\[bot\])?$`)

// reportedNote is the part of what a runner reported that goes into a message to approvers: the
// pull request's number, and who started the run if that is a plain name. A message is read on a
// phone and its text is turned into links by the program that shows it, so nothing with a dot
// or a slash in it goes in.
func reportedNote(r *Request) string {
	var parts []string
	if n := r.Reported["pull_request"]; n != "" {
		parts = append(parts, "pull request "+n)
	}
	if who := r.Reported["commenter"]; plainName.MatchString(who) {
		parts = append(parts, "started by "+who)
	}
	return strings.Join(parts, ", ")
}

// reportedView puts what a runner reported into the order and the words of the page. The pull
// request's address goes with its number.
func reportedView(r *Request) []reportedDetail {
	var out []reportedDetail
	for _, known := range reportable {
		v, ok := r.Reported[known.name]
		if !ok || known.name == "pull_request_url" {
			continue
		}
		d := reportedDetail{Label: reportedLabels[known.name], Value: v}
		if known.name == "pull_request" {
			d.URL = r.Reported["pull_request_url"]
			d.Address = strings.TrimPrefix(d.URL, "https://")
		}
		out = append(out, d)
	}
	return out
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	s.renderPage(w, r, r.PathValue("id"), 200, "")
}

func (s *Server) renderPage(w http.ResponseWriter, r *http.Request, id string, status int, msg string) {
	req, err := s.Svc.Get(r.Context(), id)
	if err != nil {
		s.message(w, statusOf(err), "Not found", "There is no such request. Links stay valid only for requests this broker made.")
		return
	}
	if req.Status == StatusPending && s.Svc.now().After(req.Deadline) {
		req.Status = StatusExpired // the sweep records it shortly
	}
	p, perr := s.Svc.Policy(r.Context())
	if perr == nil && req.Status == StatusPending {
		if why, err := s.Svc.lapsed(r.Context(), p, req); err == nil && why != "" {
			// It can no longer be decided; the next decision records it.
			req.Status = StatusSuperseded
			req.event(s.Svc.now(), why)
		}
	}
	v := pageView{R: req, RunURL: req.RunURL(), Pending: req.Status == StatusPending, Error: msg, PRURL: req.prURL(), Reported: reportedView(req), Listed: req.UnlistedRead}
	if perr == nil && v.Pending {
		// On AWS the grants that runs of one target hold at the same time share the room a
		// role has for inline policies. Where this one takes more than an even share, the
		// approver is told: another run's grant may then not fit.
		if t := p.Target(req.Target); t != nil && req.PolicyChars*t.Slots > policy.AWSInlineRoleLimit {
			v.Space = &policySpace{Chars: thousands(req.PolicyChars), Limit: thousands(policy.AWSInlineRoleLimit), Slots: t.Slots}
		}
	}
	if perr == nil && v.Pending {
		// The approver is told before deciding that a yes stands for later requests too, and
		// for how long at most: what the request wrote down when it was made. Every approver
		// reads the same number whenever they open the page, whatever the policy says at that
		// moment, and what is kept of the approval is never more than it.
		if repeatable(req) && req.StandsFor > 0 {
			v.Standing = span(time.Duration(req.StandsFor) * time.Second)
		}
	}
	if perr == nil && v.Pending {
		if names, err := s.Svc.deciders(r.Context(), p, req); err == nil {
			v.Approvers = names
		} else {
			v.Error = err.Error()
		}
	}
	page := "request.html"
	if req.Kind == KindPolicy {
		page = "policy.html"
	}
	if n := len(req.Events); n > 0 && Final(req.Status) {
		v.Outcome = req.Events[n-1].What
	}
	labels := make([]string, 0, len(req.Counts))
	for label, n := range req.Counts {
		labels = append(labels, fmt.Sprintf("%d %s", n, label))
	}
	sort.Strings(labels)
	v.Counts = labels
	for _, u := range req.Usages {
		switch {
		case u.Risk != "":
			v.Risky = append(v.Risky, u)
		case u.Write:
			v.Writes = append(v.Writes, u)
		default:
			v.Reads = append(v.Reads, u)
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.tmpl.ExecuteTemplate(w, page, v); err != nil {
		s.Svc.Log.Error("template", "error", err.Error())
	}
}

func (s *Server) message(w http.ResponseWriter, status int, title, text string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	s.tmpl.ExecuteTemplate(w, "message.html", map[string]string{"Title": title, "Text": text})
}

// enrollment checks an enrollment token and that it is unused.
func (s *Server) enrollment(ctx context.Context, token string) (*Enrollment, error) {
	e, err := s.Keys.ParseEnrollToken(token, s.Svc.now())
	if err != nil {
		return nil, refuse(403, "%v", err)
	}
	p, err := s.Svc.Policy(ctx)
	if err != nil {
		return nil, err
	}
	if e.GitHubID != 0 {
		// After a sign-in with GitHub: still the same approver, and still nothing enrolled.
		name, err := s.Svc.approverForGitHub(ctx, p, e.GitHubLogin, e.GitHubID)
		if err != nil {
			return nil, err
		}
		if name != e.Approver {
			return nil, refuse(403, "this sign-in no longer matches approver %s; sign in again", e.Approver)
		}
		if err := s.firstFactor(ctx, e.Approver, e.GitHubID); err != nil {
			return nil, err
		}
	} else if who, err := s.Svc.person(ctx, p, e.Approver); err != nil {
		return nil, err
	} else if who == nil {
		// A named approver, or an enrolled member of an approver team (adding a device).
		return nil, refuse(403, "%s is not an approver of the policy in force", e.Approver)
	}
	if _, _, err := s.Svc.Store.Get(ctx, "enroll-used/"+e.Nonce); err == nil {
		return nil, refuse(403, "this enrollment link has been used; ask for a new one")
	} else if !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	return e, nil
}

func (s *Server) enrollPage(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("t")
	if token == "" && s.SignIn != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		s.tmpl.ExecuteTemplate(w, "start.html", map[string]any{"Host": s.wa.Config.RPID})
		return
	}
	e, err := s.enrollment(r.Context(), token)
	if err != nil {
		s.message(w, statusOf(err), "Enrollment link not usable", err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.tmpl.ExecuteTemplate(w, "enroll.html", map[string]any{"E": e, "Token": token, "Host": s.wa.Config.RPID})
}

func (s *Server) enrollBegin(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		writeError(w, refuse(400, "want {token}"))
		return
	}
	e, err := s.enrollment(r.Context(), in.Token)
	if err != nil {
		writeError(w, err)
		return
	}
	ctx := r.Context()
	switch e.Method {
	case "passkey":
		// Make sure the approver has a user handle before the passkey is created for it.
		if err := updateApprover(ctx, s.Svc.Store, e.Approver, s.Svc.now(), func(*Approver) error { return nil }); err != nil {
			writeError(w, err)
			return
		}
		a, err := loadApprover(ctx, s.Svc.Store, e.Approver)
		if err != nil {
			writeError(w, err)
			return
		}
		creation, data, err := s.wa.BeginRegistration(a,
			webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
			webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
				ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired}),
			webauthn.WithExclusions(webauthn.Credentials(a.Credentials).CredentialDescriptors()))
		if err != nil {
			writeError(w, err)
			return
		}
		id, err := s.newCeremony(ctx, &ceremony{Kind: "enroll", Approver: e.Approver, Method: "passkey", EnrollNonce: e.Nonce, Data: data,
			GitHubID: e.GitHubID, GitHubLogin: e.GitHubLogin})
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"session": id, "publicKey": creation.Response})
	case "totp":
		secret, err := totp.NewSecret()
		if err != nil {
			writeError(w, err)
			return
		}
		sealed, err := s.Keys.Seal(secret, "enroll:"+e.Approver)
		if err != nil {
			writeError(w, err)
			return
		}
		id, err := s.newCeremony(ctx, &ceremony{Kind: "enroll", Approver: e.Approver, Method: "totp", EnrollNonce: e.Nonce, Secret: sealed,
			GitHubID: e.GitHubID, GitHubLogin: e.GitHubLogin})
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"session": id, "secret": secret, "uri": totp.URI("upds "+s.wa.Config.RPID, e.Approver, secret)})
	}
}

func (s *Server) enrollFinish(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		writeError(w, refuse(400, "body too large"))
		return
	}
	ctx := r.Context()
	c, err := s.takeCeremony(ctx, r.URL.Query().Get("session"), "enroll")
	if err != nil {
		writeError(w, err)
		return
	}
	now := s.Svc.now()
	switch c.Method {
	case "passkey":
		parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
		if err != nil {
			writeError(w, refuse(400, "passkey response: %v", err))
			return
		}
		a, err := loadApprover(ctx, s.Svc.Store, c.Approver)
		if err != nil {
			writeError(w, err)
			return
		}
		cred, err := s.wa.CreateCredential(a, *c.Data, parsed)
		if err != nil {
			writeError(w, refuse(400, "passkey not accepted: %v", describeWebAuthn(err)))
			return
		}
		if err := s.useEnrollment(ctx, c.EnrollNonce); err != nil {
			writeError(w, err)
			return
		}
		err = updateApprover(ctx, s.Svc.Store, c.Approver, now, func(a *Approver) error {
			if err := signedIn(a, c); err != nil {
				return err
			}
			a.Credentials = append(a.Credentials, *cred)
			return nil
		})
		if err != nil {
			writeError(w, err)
			return
		}
	case "totp":
		var in struct {
			Code string `json:"code"`
		}
		if err := json.Unmarshal(body, &in); err != nil {
			writeError(w, refuse(400, "want {code}"))
			return
		}
		secret, err := s.Keys.Open(c.Secret, "enroll:"+c.Approver)
		if err != nil {
			writeError(w, err)
			return
		}
		counter, ok := totp.Verify(secret, in.Code, now, 0)
		if !ok {
			writeError(w, refuse(403, "that code does not match; check the phone's clock and start again"))
			return
		}
		sealed, err := s.Keys.Seal(secret, "totp:"+c.Approver)
		if err != nil {
			writeError(w, err)
			return
		}
		if err := s.useEnrollment(ctx, c.EnrollNonce); err != nil {
			writeError(w, err)
			return
		}
		err = updateApprover(ctx, s.Svc.Store, c.Approver, now, func(a *Approver) error {
			if err := signedIn(a, c); err != nil {
				return err
			}
			a.TOTPSecret, a.TOTPLast, a.Failures, a.LockedUntil = sealed, counter, 0, time.Time{}
			return nil
		})
		if err != nil {
			writeError(w, err)
			return
		}
	}
	s.Svc.Log.Info("enrolled", "event", "approver.enrolled", "approver", c.Approver, "method", c.Method, "github", c.GitHubLogin)
	if s.Svc.Notify != nil {
		// Every new factor is announced: a surprise here means someone else enrolled.
		how := "with an enrollment link"
		if c.GitHubLogin != "" {
			how = "after signing in with GitHub as " + c.GitHubLogin
		}
		factor := map[string]string{"passkey": "a passkey", "totp": "a one-time code app"}[c.Method]
		s.Svc.Notify(ctx, nil, fmt.Sprintf("upds: %s enrolled %s %s.", c.Approver, factor, how))
	}
	writeJSON(w, 200, map[string]string{"status": "enrolled"})
}

// signedIn applies the rules of an enrollment that followed a sign-in with GitHub: a first factor
// only (more come from an operator's link), for the same GitHub user, who is then recorded.
func signedIn(a *Approver, c *ceremony) error {
	if c.GitHubID == 0 {
		return nil
	}
	if a.enrolled() {
		return refuse(409, "%s has a passkey or code already; to add another device, ask an operator for an enrollment link", a.Name)
	}
	if a.GitHubID != 0 && a.GitHubID != c.GitHubID {
		return refuse(409, "approver %s belongs to another GitHub user; ask the admins", a.Name)
	}
	a.GitHubID, a.GitHubLogin = c.GitHubID, c.GitHubLogin
	return nil
}

// firstFactor refuses a sign-in enrollment for an approver who has a factor already, or who
// belongs to another GitHub user.
func (s *Server) firstFactor(ctx context.Context, name string, id int64) error {
	a, err := loadApprover(ctx, s.Svc.Store, name)
	if err != nil {
		return err
	}
	return signedIn(a, &ceremony{GitHubID: id})
}

// useEnrollment burns an enrollment link; a second use fails.
func (s *Server) useEnrollment(ctx context.Context, nonce string) error {
	if _, err := s.Svc.Store.Put(ctx, "enroll-used/"+nonce, []byte(`{}`), ""); errors.Is(err, ErrConflict) {
		return refuse(403, "this enrollment link has been used")
	} else if err != nil {
		return err
	}
	return nil
}

// SweepCeremonies deletes expired ceremony sessions.
func (s *Server) SweepCeremonies(ctx context.Context) error {
	keys, err := s.Svc.Store.List(ctx, "sessions/")
	if err != nil {
		return err
	}
	now := s.Svc.now().Unix()
	for _, k := range keys {
		exp, _, _ := strings.Cut(strings.TrimPrefix(k, "sessions/"), "-")
		if n, err := strconv.ParseInt(exp, 10, 64); err == nil && n < now {
			s.Svc.Store.Delete(ctx, k)
		}
	}
	return nil
}
