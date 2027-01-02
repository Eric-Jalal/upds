package broker

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Eric-Jalal/upds/internal/derive"
	"github.com/Eric-Jalal/upds/internal/grant"
)

// Request statuses.
const (
	StatusPending    = "pending"    // waiting for approvals
	StatusGranting   = "granting"   // approved, the grant is being made
	StatusGranted    = "granted"    // the run holds the permissions until the grant expires
	StatusDenied     = "denied"     // an approver said no
	StatusFailed     = "failed"     // approved, but the grant could not be made
	StatusRevoked    = "revoked"    // the run finished and the grant was taken away
	StatusExpired    = "expired"    // nobody decided in time, or the grant ran out
	StatusSuperseded = "superseded" // the same run asked again before a decision
	StatusWithdrawn  = "withdrawn"  // the run gave up before a decision
)

// Phases: a grant for the plan (refresh reads, before a plan exists) or for the apply.
const (
	PhasePlan  = "plan"
	PhaseApply = "apply"
)

// Final reports whether a status will not change again.
func Final(status string) bool {
	switch status {
	case StatusPending, StatusGranting, StatusGranted:
		return false
	}
	return true
}

// Request is one run's request for permissions, or a pipeline's proposal of a new policy (Kind
// "policy").
type Request struct {
	ID       string    `json:"id"`
	Kind     string    `json:"kind,omitempty"`
	Target   string    `json:"target"`
	Phase    string    `json:"phase"`
	Platform string    `json:"platform"`
	Status   string    `json:"status"`
	Created  time.Time `json:"created"`
	// Deadline is when an undecided request expires.
	Deadline time.Time `json:"deadline"`
	Ended    time.Time `json:"ended,omitzero"`
	TTL      int64     `json:"ttl_seconds"`
	// Run holds the pipeline token's claims: repository, ref, sha, actor, run id.
	Run map[string]string `json:"run"`
	// Member (Google Cloud) or role (AWS) that receives the grant.
	Grantee    string `json:"grantee"`
	PlanSHA256 string `json:"plan_sha256,omitempty"`
	Tool       string `json:"tool"`
	// TargetDigest is the target's Digest when the request was made: if what the target grants
	// or who may ask changes before the decision, the request lapses.
	TargetDigest string `json:"target_digest,omitempty"`
	// PR is the pull request of a request from the comment flow.
	PR int `json:"pr,omitempty"`

	Changes     []derive.Change  `json:"changes"`
	Usages      []derive.Usage   `json:"usages"`
	Permissions []string         `json:"permissions"` // exactly what is granted, sorted
	Extra       []string         `json:"extra,omitempty"`
	Elsewhere   map[string]int   `json:"other_platforms,omitempty"` // permissions on platforms this target does not grant
	Missing     []derive.Missing `json:"missing_manifests,omitempty"`
	Gaps        []derive.Gap     `json:"incomplete_manifests,omitempty"`
	// UndeclaredData are data sources with no declaration (plan phase); nothing is granted for them.
	UndeclaredData []string       `json:"data_sources_without_declaration,omitempty"`
	Destructive    []string       `json:"destructive,omitempty"`
	Counts         map[string]int `json:"counts"`
	Risky          int            `json:"risky"`
	Hash           string         `json:"hash"`
	Needed         int            `json:"approvals_needed"`
	Approvals      []Decision     `json:"approvals,omitempty"`
	Denial         *Decision      `json:"denial,omitempty"`
	Grant          *grant.Record  `json:"grant,omitempty"`
	Error          string         `json:"error,omitempty"`
	PollHash       string         `json:"poll_hash"`
	Previous       string         `json:"previous,omitempty"` // the job's earlier request that may hold a grant
	// CodeFailures counts wrong one-time codes per approver on this request.
	CodeFailures map[string]int `json:"code_failures,omitempty"`
	// Slot is the target's grant slot this request's grant uses.
	Slot int `json:"slot,omitempty"`
	// EndRequested records that the request is to end: its run ended, or asked again, while the
	// grant was being made or was there. The grant is taken away right after that.
	EndRequested bool              `json:"end_requested,omitempty"`
	Events       []Event           `json:"events,omitempty"`
	Meta         map[string]string `json:"meta,omitempty"`
	// RunDigest is a digest of the claims of the run's token as they came, without the ones
	// that number a run and the ones that say who started it. Run holds each claim as a text
	// of bounded length and leaves out a claim that is an object. This digest leaves nothing
	// out, so that two runs are the same pipeline only when their tokens say the same.
	RunDigest string `json:"run_digest,omitempty"`
	// StandsFor is how long, in seconds, an approval of this request stands for later requests
	// of its pipeline: the target's repeat_within when the request was made. It is zero when
	// the rule was off then, and for a request the rule never decides. The approval page says
	// it, and an approval covers it: it is part of the request's digest.
	StandsFor int64 `json:"stands_for,omitempty"`
	// RepeatOf is the earlier request people approved, when this one was granted without a
	// person because everything it asks for was in that one (the target's repeat_within).
	RepeatOf string `json:"repeat_of,omitempty"`
	// PolicyChars is the size of the inline policy the grant is written as, in characters as
	// AWS counts them (AWS). AWS gives a role 10,240 of them for all its inline policies, so the
	// grants that runs of one target hold at the same time share that space.
	PolicyChars int `json:"policy_chars,omitempty"`
	// AboveProject are the permissions that apply above the project, at an organization, a
	// folder or a billing account (Google Cloud). A grant in the project cannot give them: they
	// are left out of it, and the approver is told before deciding.
	AboveProject []string `json:"above_project,omitempty"`
	// Unlisted are the permissions Google's table of permissions does not have (Google Cloud),
	// and UnlistedRead the day that table was read: the table the request was held against
	// when it was made, which a later version of the service may no longer carry.
	Unlisted     []string `json:"unlisted,omitempty"`
	UnlistedRead string   `json:"unlisted_read,omitempty"`
	// Reported is what the runner said about the run and its token does not prove.
	Reported map[string]string `json:"reported,omitempty"`
	// ReportedDropped names the details the runner sent whose values were not taken.
	ReportedDropped []string `json:"reported_dropped,omitempty"`
	// Policy is the proposed policy of a request of kind "policy".
	Policy *PolicyChange `json:"policy,omitempty"`
	// Gate is set on a request whose job is held by GitHub until the grant is made (gate.go).
	Gate *RequestGate `json:"gate,omitempty"`
}

// Decision is an approver's yes or no.
type Decision struct {
	Approver string    `json:"approver"`
	Method   string    `json:"method"` // passkey or totp
	At       time.Time `json:"at"`
	// Enrolment says which enrolment under the approver's name decided: a digest of the
	// enrolment's own random handle, noted by the service when the decision is taken. A name
	// that is reset or given to someone else later is another enrolment.
	Enrolment string `json:"enrolment,omitempty"`
	// For a passkey decision, the signed data: the challenge inside client_data is
	// Challenge(request hash, decision, nonce), so the signature proves what was approved.
	Nonce      string `json:"nonce,omitempty"`
	Credential string `json:"credential_id,omitempty"`
	ClientData string `json:"client_data,omitempty"`
	AuthData   string `json:"authenticator_data,omitempty"`
	Signature  string `json:"signature,omitempty"`
}

// Event is one line of a request's history.
type Event struct {
	At   time.Time `json:"at"`
	What string    `json:"what"`
}

func (r *Request) event(now time.Time, what string) {
	r.Events = append(r.Events, Event{At: now, What: what})
}

func (r *Request) end(now time.Time, status, what string) {
	r.Status = status
	r.Ended = now
	r.event(now, what)
}

// Approved reports whether an approver already approved.
func (r *Request) Approved(name string) bool {
	for _, d := range r.Approvals {
		if d.Approver == name {
			return true
		}
	}
	return false
}

// Repository names the run's source for people: GitHub repository or GitLab project.
func (r *Request) Repository() string {
	for _, k := range []string{"repository", "project_path"} {
		if v := r.Run[k]; v != "" {
			return v
		}
	}
	return r.Run["sub"]
}

// RunURL links to the run when the issuer is a known CI system.
func (r *Request) RunURL() string {
	switch {
	case r.Run["iss"] == "https://token.actions.githubusercontent.com" && r.Run["repository"] != "" && r.Run["run_id"] != "":
		return "https://github.com/" + r.Run["repository"] + "/actions/runs/" + r.Run["run_id"]
	case r.Run["ci_config_ref_uri"] != "" && r.Run["project_path"] != "" && r.Run["pipeline_id"] != "":
		host := strings.SplitN(r.Run["ci_config_ref_uri"], "/", 2)[0]
		return "https://" + host + "/" + r.Run["project_path"] + "/-/pipelines/" + r.Run["pipeline_id"]
	}
	return ""
}

// Actor is who started the run, by their CI login.
func (r *Request) Actor() string {
	for _, k := range []string{"actor", "user_login", "build_creator"} {
		if v := r.Run[k]; v != "" {
			return v
		}
	}
	return ""
}

// ApprovalHash is the digest of everything an approval of the request covers. For a request to
// grant it is the SHA-256 of ApprovalText: the id, the target, the phase, the platform, who
// receives the grant, the plan, the grant's length, how long the approval stands for later
// requests, and the permissions. For a proposal of a new policy: its kind, its id, the digest of
// the policy text and the version it replaces.
//
// An approval names this digest: a passkey signs a challenge made from it, the decision and a
// nonce, and a one-time code is taken only for the digest the page showed. A grant order
// carries it.
func ApprovalHash(r *Request) string { return hashOf(r) }

// ApprovalDigest is ApprovalHash for a request that is being made. It refuses a request that
// has no digest: one with a member that holds a line break, which in the text the digest is
// taken over could pass for two members.
func ApprovalDigest(r *Request) (string, error) {
	if r.Kind != KindPolicy {
		if member := plainLines(r); member != "" {
			return "", fmt.Errorf("the request's %s holds a line break, so the request has no digest and cannot be approved", member)
		}
	}
	return hashOf(r), nil
}

// hashOf is the digest of everything an approval covers.
func hashOf(r *Request) string {
	if r.Kind == KindPolicy {
		// The policy text and the version it replaces.
		b, _ := json.Marshal(struct {
			Kind, ID, SHA256 string
			From             int
		}{r.Kind, r.ID, r.Policy.SHA256, r.Policy.From})
		sum := sha256.Sum256(b)
		return hex.EncodeToString(sum[:])
	}
	return digest(ApprovalText(r))
}

// ApprovalText is what the digest of a request to grant is taken over: a text that any program
// in any language writes the same way (the specification, document 2, R-14). One member on a
// line, each line ended by a line feed, the permissions last, one on a line, with their number
// before them.
//
// No member may hold a line feed or a carriage return, or one member could pass for two. A
// request is checked for that when it is made (plainLines).
func ApprovalText(r *Request) string {
	var b strings.Builder
	b.WriteString("upds-request/v1\n")
	for _, m := range [][2]string{{"id", r.ID}, {"target", r.Target}, {"phase", r.Phase}, {"platform", r.Platform}, {"grantee", r.Grantee}, {"plan", r.PlanSHA256}} {
		b.WriteString(m[0] + ":" + m[1] + "\n")
	}
	fmt.Fprintf(&b, "seconds:%d\nstands:%d\npermissions:%d\n", r.TTL, r.StandsFor, len(r.Permissions))
	for _, p := range r.Permissions {
		b.WriteString(p + "\n")
	}
	return b.String()
}

// plainLines reports which member of a request holds a line feed or a carriage return, if any.
// Such a request has no digest: in the text the digest is taken over, one member could pass for
// two.
func plainLines(r *Request) string {
	members := map[string]string{"id": r.ID, "target": r.Target, "phase": r.Phase, "platform": r.Platform, "grantee": r.Grantee, "plan_sha256": r.PlanSHA256}
	for _, name := range []string{"id", "target", "phase", "platform", "grantee", "plan_sha256"} {
		if strings.ContainsAny(members[name], "\n\r") {
			return name
		}
	}
	for _, p := range r.Permissions {
		if strings.ContainsAny(p, "\n\r") {
			return "permissions"
		}
	}
	return ""
}

// Challenge is what a passkey signs for a decision on a request: a digest of the request hash,
// the decision and a one-time nonce.
func Challenge(hash, decision, nonce string) []byte {
	sum := sha256.Sum256([]byte("upds-approval/v1\x00" + hash + "\x00" + decision + "\x00" + nonce))
	return sum[:]
}

var idEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// newToken returns n random bytes, base32 encoded in lower case (URL safe).
func newToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // the system's randomness source failed: nothing safe can continue
	}
	return strings.ToLower(idEncoding.EncodeToString(b))
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// flatten turns token claims into strings, leaving out timing claims.
func flatten(claims map[string]any) map[string]string {
	out := map[string]string{}
	for k, v := range claims {
		switch k {
		case "exp", "iat", "nbf", "jti":
			continue
		}
		var s string
		switch x := v.(type) {
		case string:
			s = x
		case float64:
			s = strconv.FormatFloat(x, 'f', -1, 64)
		case bool:
			s = strconv.FormatBool(x)
		case []any:
			parts := make([]string, 0, len(x))
			for _, p := range x {
				if ps, ok := p.(string); ok {
					parts = append(parts, ps)
				}
			}
			sort.Strings(parts)
			s = strings.Join(parts, ",")
		default:
			continue
		}
		if len(s) > 512 {
			s = s[:512]
		}
		out[k] = s
	}
	return out
}

// decided is when the last approval of a request came in, and when it was made if none has.
func (r *Request) decided() time.Time {
	at := r.Created
	for _, d := range r.Approvals {
		if d.At.After(at) {
			at = d.At
		}
	}
	return at
}
