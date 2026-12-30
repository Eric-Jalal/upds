package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/Eric-Jalal/upds/internal/github"
)

// A policy kept in the store (policy: store) changes while the broker runs. A pipeline, normally
// the infrastructure repository's main branch, proposes a new version; the proposal is a request
// of kind "policy" and goes through the same approval page, passkey and code checks as a grant.
// When the policy's admins have approved it, it becomes the current policy, which every broker
// instance reads before each decision. Nothing restarts.

// KindPolicy marks a request that proposes a new policy.
const KindPolicy = "policy"

// StatusApplied: an approved policy proposal became the current policy.
const StatusApplied = "applied"

const (
	policyKey     = "policy/current.json"
	policyOpenKey = "policy/open.json"
	maxPolicySize = 256 << 10
)

func policyVersionKey(v int) string { return fmt.Sprintf("policy/versions/%06d.json", v) }

// PolicyRecord is a version of the policy as stored.
type PolicyRecord struct {
	Version int       `json:"version"`
	YAML    string    `json:"yaml"`
	SHA256  string    `json:"sha256"`
	At      time.Time `json:"at"`
	// By names who approved it, or "operator" for a policy written with upds-broker policy.
	By       []string `json:"by"`
	Proposal string   `json:"proposal,omitempty"`
	// Source is the proposing run (repository, ref, commit, actor) or the operator's reason.
	Source string `json:"source,omitempty"`
	// Repo, Commit and Path say where this version's text was in git (from the proposing run, or
	// given to policy init/set): the next proposal is checked for who changed the file since.
	Repo   string `json:"repo,omitempty"`
	Commit string `json:"commit,omitempty"`
	Path   string `json:"path,omitempty"`
}

// PolicyChange is what a policy proposal carries.
type PolicyChange struct {
	// From is the version the proposal was made against; it is applied only onto that version.
	From      int    `json:"from"`
	FromStore string `json:"from_store"`
	YAML      string `json:"yaml"`
	SHA256    string `json:"sha256"`
	// Notes say in words what changes; Diff is the text comparison with a little context.
	Notes []PolicyNote `json:"notes"`
	Diff  []DiffLine   `json:"diff"`
	// Version is the version it became when applied.
	Version int `json:"version,omitempty"`
	// Path is the policy file in the proposing repository. Changes are the commits that changed
	// it since the version in force, the pull requests they came through and who opened them
	// (looked up with the broker's GitHub App): the openers may not approve the change. Unchecked
	// says why that could be checked only in part; then, or when commits came in without a pull
	// request, the change needs at least two approvals.
	Path      string              `json:"path,omitempty"`
	Changes   *github.FileChanges `json:"changes,omitempty"`
	Unchecked string              `json:"unchecked,omitempty"`
}

// ChangeLookup says who changed a file between two commits, and what a file holds at a commit
// (github.App).
type ChangeLookup interface {
	FileChanges(ctx context.Context, repo, path, base, head string) (*github.FileChanges, error)
	FileSHA256(ctx context.Context, repo, path, ref string) (string, error)
}

// changesOf looks up who changed the policy file since the version in force, when the run comes
// from the GitHub the broker's app belongs to. Without the app, or from another CI system, there
// is nothing to look up and only the run's actor is kept from approving.
//
// The file at path in the run's commit must hold exactly the proposed text (digest sha): the path
// is the pipeline's word, and the history read is that file's.
func (s *Service) changesOf(ctx context.Context, run map[string]string, path, sha string, rec *PolicyRecord) (*github.FileChanges, string, error) {
	if s.Changes == nil || !s.sameGitHub(run["iss"]) {
		return nil, "", nil
	}
	repo, head := run["repository"], run["sha"]
	switch {
	case repo == "" || head == "":
		return nil, "", refuse(422, "the run's token names no repository and commit, so who changed the policy cannot be looked up")
	case path == "":
		return nil, "", refuse(422, "the proposal names no file path: update upds (upds policy propose sends it)")
	}
	fail := func(err error) error {
		s.Log.Warn("policy change history unknown", "event", "policy.history_failed", "repository", repo, "error", err.Error())
		var he *github.HTTPError
		var ue *url.Error
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			return refuse(503, "GitHub took too long to say who changed the policy: try again")
		case errors.As(err, &he) && he.RateLimited:
			return refuse(503, "GitHub is rate-limiting the broker (%v): try again later", err)
		case errors.As(err, &ue):
			return refuse(503, "GitHub could not be reached (%v): try again", err)
		case errors.As(err, &he) && (he.Status == 401 || he.Status == 403):
			return refuse(424, "the broker's GitHub App cannot read %s (%v): give it Contents: read and Pull requests: read on that repository", repo, err)
		case errors.As(err, &he) && he.Status == 404:
			return refuse(422, "there is no file %s at %s in %s, or the broker's GitHub App cannot read that repository (it needs Contents: read and Pull requests: read): %v", path, head, repo, err)
		case errors.As(err, &he):
			return refuse(503, "cannot look up who changed the policy (%v): try again", err)
		}
		return refuse(422, "cannot check who changed the policy: %v", err)
	}
	ctx, cancel := context.WithTimeout(ctx, lookupLimit)
	defer cancel()
	got, err := s.Changes.FileSHA256(ctx, repo, path, head)
	if err != nil {
		return nil, "", fail(err)
	}
	if got != sha {
		return nil, "", refuse(422, "the proposed text is not the content of %s at commit %s in %s", path, head, repo)
	}
	base := rec.Commit
	if rec.Repo != repo || rec.Path != path {
		base = "" // the version in force came from elsewhere: no range to read
	}
	ch, err := s.Changes.FileChanges(ctx, repo, path, base, head)
	if err != nil {
		return nil, "", fail(err)
	}
	unchecked := ""
	if ch.Partial != "" {
		// A proposal is never blocked for this: what could be read is checked, the page says
		// so, and the change needs a second approval.
		unchecked = fmt.Sprintf("who changed %s since version %d could not be read in full: %s", path, rec.Version, ch.Partial)
	}
	return ch, unchecked, nil
}

// lookupLimit bounds the check of who changed the policy file, below the server's write
// timeout, so a slow GitHub gives the pipeline an answer (try again) rather than a dropped
// connection.
const lookupLimit = 90 * time.Second

// needed is how many approvals a proposal needs under a policy: the admins' number, and at least
// two when who changed the file is not known in full, so that at least one approver is not its
// unknown author; but only when two admins who may approve it remain, so it never waits for
// approvals nobody can give.
func (s *Service) needed(ctx context.Context, p *Policy, r *Request) int {
	n := p.Admins.Approvals
	if r.Policy.uncertain() && n < 2 && s.eligibleAdmins(ctx, p, r) >= 2 {
		n = 2
	}
	return n
}

// uncertain: who changed the policy file is not known in full.
func (c *PolicyChange) uncertain() bool {
	return c.Unchecked != "" || c.Changes != nil && len(c.Changes.Direct)+len(c.Changes.Others) > 0
}

// eligibleAdmins counts the admins who may approve a proposal: in the admins' pool, neither the
// run's actor nor an opener of the pull requests that changed the file. Team members are counted
// from their teams; a team that cannot be read counts nobody.
func (s *Service) eligibleAdmins(ctx context.Context, p *Policy, r *Request) int {
	if p.Admins == nil {
		return 0
	}
	pool := p.Admins.Approvers
	if len(pool) == 0 {
		for _, a := range p.Approvers {
			pool = append(pool, a.Name)
		}
		for _, team := range p.Teams {
			pool = append(pool, "team:"+team)
		}
	}
	seen := map[string]bool{}
	count := func(who *person) int {
		key := strings.ToLower(who.Login)
		if key == "" {
			key = "name:" + who.Name
		}
		if seen[key] {
			return 0
		}
		seen[key] = true
		same, _ := s.startedBy(who, r)
		if _, opened := changedBy(who, r.Policy.Changes); same || opened {
			return 0
		}
		return 1
	}
	n := 0
	for _, e := range pool {
		if team, ok := strings.CutPrefix(e, "team:"); ok {
			if s.Teams == nil {
				continue
			}
			members, err := s.Teams.Members(ctx, team)
			if err != nil {
				continue
			}
			for id, login := range members {
				n += count(&person{Name: login, Login: login, ID: id})
			}
			continue
		}
		if a := p.Approver(e); a != nil {
			n += count(&person{Name: a.Name, Login: a.Login, ID: a.GitHubID, Named: true})
		}
	}
	return n
}

// changedBy returns the GitHub account a person is among the openers of the pull requests that
// changed the policy file, if they are. Commit authors and committers are shown, not blocked:
// git metadata is chosen by whoever commits, so blocking on it would let anyone with a commit
// keep chosen admins from approving. Where the openers are not known in full (commits without a
// pull request, a partial history), the change needs a second approval instead (needed).
func changedBy(who *person, ch *github.FileChanges) (github.Author, bool) {
	if ch == nil {
		return github.Author{}, false
	}
	for _, a := range ch.Openers {
		if who.ID != 0 && who.ID == a.ID || who.Login != "" && strings.EqualFold(who.Login, a.Login) {
			return a, true
		}
	}
	return github.Author{}, false
}

// Policy returns the policy in force: the configuration file's, or the store's current version.
// The store is read on every call, so a change applies to the next decision on every instance.
func (s *Service) Policy(ctx context.Context) (*Policy, error) {
	p, _, _, err := s.currentPolicy(ctx)
	return p, err
}

// currentPolicy returns the policy with its record and store version (store only).
func (s *Service) currentPolicy(ctx context.Context) (*Policy, *PolicyRecord, string, error) {
	if !s.Config.InStore() {
		return &s.Config.Policy, nil, "", nil
	}
	b, ver, err := s.Store.Get(ctx, policyKey)
	if errors.Is(err, ErrNotFound) {
		return nil, nil, "", refuse(503, "the broker has no policy yet: run upds-broker policy init")
	}
	if err != nil {
		return nil, nil, "", err
	}
	var rec PolicyRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return nil, nil, "", fmt.Errorf("%s: %w", policyKey, err)
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if s.policyVer == ver && s.policy != nil {
		return s.policy, &rec, ver, nil
	}
	p, err := ParsePolicy([]byte(rec.YAML))
	if err != nil {
		return nil, nil, "", fmt.Errorf("stored policy version %d: %w", rec.Version, err)
	}
	p.Version = rec.Version
	s.policy, s.policyVer = p, ver
	return p, &rec, ver, nil
}

// SetPolicy writes a policy into the store with the operator's own access to the store, without
// approvals: the first policy (first true: refused if one exists), or a way back when no admin
// can approve. It is recorded as set by "operator" with the reason given.
//
// at, when given, says where the text is in git (repository, commit, path), so the next proposal
// can be checked for who changed the file since.
func SetPolicy(ctx context.Context, st Store, raw []byte, reason string, now time.Time, first bool, at ...string) (*PolicyRecord, error) {
	if len(raw) > maxPolicySize {
		return nil, fmt.Errorf("policy: larger than %d KiB", maxPolicySize>>10)
	}
	if _, err := ParsePolicy(raw); err != nil {
		return nil, err
	}
	if strings.TrimSpace(reason) == "" {
		return nil, errors.New("a reason is required: it is kept with the version")
	}
	var cur PolicyRecord
	ver, err := getJSON(ctx, st, policyKey, &cur)
	switch {
	case errors.Is(err, ErrNotFound):
		ver = ""
	case err != nil:
		return nil, err
	case first:
		return nil, fmt.Errorf("a policy exists (version %d): change it with a proposal, or with policy set", cur.Version)
	default:
		if err := archive(ctx, st, &cur); err != nil {
			return nil, err
		}
	}
	rec := &PolicyRecord{Version: cur.Version + 1, YAML: string(raw), SHA256: digest(string(raw)), At: now.UTC(),
		By: []string{"operator"}, Source: reason}
	if len(at) == 3 && at[1] != "" {
		if !hexCommit(at[1]) || !strings.Contains(at[0], "/") || at[2] == "" {
			return nil, errors.New("the git location needs owner/repo, a full commit SHA and the file's path")
		}
		rec.Repo, rec.Commit, rec.Path = at[0], at[1], at[2]
	}
	if _, err := putJSON(ctx, st, policyKey, rec, ver); errors.Is(err, ErrConflict) {
		return nil, errors.New("the policy changed while it was written; run the command again")
	} else if err != nil {
		return nil, err
	}
	if err := archive(ctx, st, rec); err != nil {
		return rec, fmt.Errorf("version %d is current, but its history copy failed: %w", rec.Version, err)
	}
	return rec, nil
}

// archive keeps a version under policy/versions/. It is written before anything replaces the
// version (and again after it is written), so the history is complete even when an instance stops
// half way; writing it twice changes nothing.
func archive(ctx context.Context, st Store, rec *PolicyRecord) error {
	if _, err := putJSON(ctx, st, policyVersionKey(rec.Version), rec, ""); err != nil && !errors.Is(err, ErrConflict) {
		return err
	}
	return nil
}

// CurrentPolicy reads the stored policy record, for the operator's tools.
func CurrentPolicy(ctx context.Context, st Store) (*PolicyRecord, error) {
	var rec PolicyRecord
	if _, err := getJSON(ctx, st, policyKey, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// ProposeInput is a pipeline's proposal of a new policy.
type ProposeInput struct {
	Policy string `json:"policy"`
	// Path is the policy file's path in the repository, for the check of who changed it.
	Path string `json:"path,omitempty"`
}

// Propose verifies the pipeline's token against the current policy's proposers, checks the new
// policy and stores a pending proposal, which replaces any earlier undecided one. A proposal equal
// to the current policy returns no request.
func (s *Service) Propose(ctx context.Context, token string, in ProposeInput) (*Request, string, error) {
	if !s.Config.InStore() {
		return nil, "", refuse(409, "this broker reads its policy from its configuration file (policy: file); a change needs a restart there")
	}
	claims, err := s.Verifiers.Verify(ctx, token)
	if err != nil {
		return nil, "", refuse(401, "%v", err)
	}
	run := flatten(claims)
	cur, rec, ver, err := s.currentPolicy(ctx)
	if err != nil {
		return nil, "", err
	}
	if len(cur.Admins.Proposers) == 0 {
		return nil, "", refuse(403, "the current policy names no proposers (admins.proposers): only the operator can change it")
	}
	if ok, why := matchClaims(cur.Admins.Proposers, run); !ok {
		s.Log.Warn("proposal refused", "event", "policy.refused", "reason", why, "sub", run["sub"])
		return nil, "", refuse(403, "this pipeline may not propose policy changes: %s", why)
	}
	if len(in.Policy) > maxPolicySize {
		return nil, "", refuse(413, "policy: larger than %d KiB", maxPolicySize>>10)
	}
	next, err := ParsePolicy([]byte(in.Policy))
	if err == nil {
		err = s.Config.Accepts(next)
	}
	if err != nil {
		return nil, "", refuse(422, "%v", err)
	}
	sha := digest(in.Policy)
	if sha == rec.SHA256 {
		// The repository holds the policy in force: an undecided proposal it moved on from (a
		// change that was reverted) must not be approved any more.
		if err := s.setOpenProposal(ctx, "", "the proposed file became the policy in force again; nothing to change"); err != nil {
			return nil, "", err
		}
		return nil, "", nil
	}
	changes, unchecked, err := s.changesOf(ctx, run, in.Path, sha, rec)
	if err != nil {
		return nil, "", err
	}
	now := s.now()
	notes := policyNotes(cur, next)
	for _, slip := range s.CeilingSlips(next) {
		// Shown to the admins beside the changes. It is a warning about the text, not a loosening.
		notes = append(notes, PolicyNote{Text: slip})
	}
	for _, t := range next.Targets {
		// An extra permission that no custom role can hold would make every request of the
		// target fail once the policy is in force. The admins read that before they decide.
		for _, note := range t.ExtraNotes() {
			notes = append(notes, PolicyNote{Text: "target " + t.Name + ": " + note})
		}
	}
	r := &Request{
		ID: newToken(16), Kind: KindPolicy, Status: StatusPending, Created: now,
		Deadline: now.Add(time.Duration(s.Config.ApprovalWindow)), Run: run, Needed: cur.Admins.Approvals,
		Policy: &PolicyChange{From: rec.Version, FromStore: ver, YAML: in.Policy, SHA256: sha,
			Notes: notes, Diff: lineDiff(rec.YAML, in.Policy), Path: in.Path, Changes: changes, Unchecked: unchecked},
	}
	r.Needed = s.needed(ctx, cur, r)
	poll := newToken(32)
	r.PollHash = digest(poll)
	r.Hash = hashOf(r)
	r.event(now, fmt.Sprintf("proposed version %d with %d change(s)", rec.Version+1, len(r.Policy.Notes)))
	if _, err := putJSON(ctx, s.Store, "requests/"+r.ID+".json", r, ""); err != nil {
		return nil, "", err
	}
	// Open first, so the sweep expires the proposal even if replacing the older one fails.
	if _, err := s.Store.Put(ctx, "open/"+r.ID, []byte("{}"), ""); err != nil {
		return nil, "", err
	}
	if err := s.setOpenProposal(ctx, r.ID, "replaced by proposal "+r.ID); err != nil {
		return nil, "", err
	}
	s.Log.Info("policy proposed", "event", "policy.proposed", "request", r.ID, "from", rec.Version,
		"repository", r.Repository(), "actor", r.Actor(), "notes", len(r.Policy.Notes), "weakens", r.Policy.Weakens())
	if s.Notify != nil {
		s.Notify(ctx, r, s.announce(r))
	}
	return r, poll, nil
}

// setOpenProposal makes id the one undecided proposal ("" for none): the one before it is
// superseded with the reason why, so an admin never approves a text the repository moved on from.
func (s *Service) setOpenProposal(ctx context.Context, id, why string) error {
	for attempt := 0; attempt < 10; attempt++ {
		var open struct {
			ID string `json:"id"`
		}
		ver, err := getJSON(ctx, s.Store, policyOpenKey, &open)
		if errors.Is(err, ErrNotFound) {
			ver = ""
		} else if err != nil {
			return err
		}
		if open.ID != "" && open.ID != id {
			_, err := update(ctx, s.Store, "requests/"+open.ID+".json", func(x *Request) error {
				if x.Status == StatusPending {
					x.end(s.now(), StatusSuperseded, why)
				}
				return nil
			})
			if err != nil && !errors.Is(err, ErrNotFound) {
				return err
			}
		}
		if open.ID == id {
			return nil
		}
		open.ID = id
		if _, err := putJSON(ctx, s.Store, policyOpenKey, open, ver); err == nil {
			return nil
		} else if !errors.Is(err, ErrConflict) {
			return err
		}
	}
	return ErrConflict
}

// decidePolicy records an admin's decision on a proposal and applies it when enough are in.
func (s *Service) decidePolicy(ctx context.Context, p *Policy, id string, d Decision, approve bool, hash string) (*Request, error) {
	who, err := s.person(ctx, p, d.Approver)
	if err != nil {
		return nil, err
	}
	apply := false
	r, err := update(ctx, s.Store, "requests/"+id+".json", func(r *Request) error {
		apply = false
		now := s.now()
		switch {
		case r.Status == StatusPending && now.After(r.Deadline):
			r.end(now, StatusExpired, "expired without a decision")
			return nil
		case r.Status != StatusPending:
			return refuse(409, "this proposal is %s", r.Status)
		case hash != r.Hash:
			return refuse(409, "the proposal changed since the page was loaded; reload it")
		case r.Policy.From != p.Version:
			r.end(now, StatusSuperseded, fmt.Sprintf("the policy became version %d after this proposal; propose again", p.Version))
			return nil
		case !p.IsAdmin(who):
			return refuse(403, "%s may not decide on policy changes", d.Approver)
		}
		if !approve {
			r.Denial = &d
			r.end(now, StatusDenied, d.Approver+" denied with "+d.Method)
			return nil
		}
		switch same, unknown := s.startedBy(who, r); {
		case unknown:
			return refuse(403, "cannot tell who proposed this change, so nobody may approve it")
		case same:
			return refuse(403, "%s started the run that proposed this change and may not approve it", d.Approver)
		}
		if a, ok := changedBy(who, r.Policy.Changes); ok {
			return refuse(403, "%s changed the policy file in this change (as GitHub user %s) and may not approve it", d.Approver, a.Login)
		}
		switch {
		case r.Approved(d.Approver):
			return refuse(409, "%s has already approved", d.Approver)
		}
		r.Approvals = append(r.Approvals, d)
		r.event(now, d.Approver+" approved with "+d.Method)
		r.Needed = s.needed(ctx, p, r)
		valid, err := s.countValid(ctx, p, r)
		if err != nil {
			return err
		}
		if valid >= r.Needed {
			r.Status = StatusGranting
			apply = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.Log.Info("decision", "event", "policy.decision", "request", id, "approver", d.Approver, "method", d.Method,
		"approve", approve, "status", r.Status)
	if !apply {
		if r.Status == StatusDenied && s.Notify != nil {
			s.Notify(ctx, r, fmt.Sprintf("upds: %s denied the policy change proposed by %s.", d.Approver, r.Repository()))
		}
		return r, nil
	}
	return s.applyPolicy(context.WithoutCancel(ctx), r)
}

// applyPolicy makes an approved proposal the current policy, only if the policy is still the
// version the proposal was made against.
func (s *Service) applyPolicy(ctx context.Context, r *Request) (*Request, error) {
	now := s.now()
	by := make([]string, 0, len(r.Approvals))
	for _, d := range r.Approvals {
		by = append(by, d.Approver)
	}
	rec := &PolicyRecord{Version: r.Policy.From + 1, YAML: r.Policy.YAML, SHA256: r.Policy.SHA256, At: now, By: by,
		Proposal: r.ID, Source: proposer(r), Repo: r.Run["repository"], Path: r.Policy.Path}
	// Only a branch's commit is a base later runs build on (a pull request's merge ref is not).
	if hexCommit(r.Run["sha"]) && strings.HasPrefix(r.Run["ref"], "refs/heads/") {
		rec.Commit = r.Run["sha"]
	}
	lapse := func() (*Request, error) {
		return update(ctx, s.Store, "requests/"+r.ID+".json", func(x *Request) error {
			x.end(s.now(), StatusSuperseded, "the policy changed while this proposal was approved; propose again")
			return nil
		})
	}
	var cur PolicyRecord
	ver, err := getJSON(ctx, s.Store, policyKey, &cur)
	if err != nil {
		return s.fail(ctx, r.ID, fmt.Errorf("reading the policy: %w", err))
	}
	if ver != r.Policy.FromStore {
		return lapse()
	}
	if err := archive(ctx, s.Store, &cur); err != nil {
		return s.fail(ctx, r.ID, fmt.Errorf("keeping version %d in the history: %w", cur.Version, err))
	}
	_, err = putJSON(ctx, s.Store, policyKey, rec, r.Policy.FromStore)
	if errors.Is(err, ErrConflict) {
		return lapse()
	}
	if err != nil {
		return s.fail(ctx, r.ID, fmt.Errorf("writing the policy: %w", err))
	}
	return s.recordApplied(ctx, r.ID, rec, true)
}

// recordApplied marks a proposal applied once its version was written; announce says so to the
// approvers (not when the sweep finds it later, possibly replaced since).
func (s *Service) recordApplied(ctx context.Context, id string, rec *PolicyRecord, announce bool) (*Request, error) {
	if err := archive(ctx, s.Store, rec); err != nil {
		s.Log.Error("policy history copy failed", "event", "policy.history_failed", "version", rec.Version, "error", err.Error())
	}
	out, err := update(ctx, s.Store, "requests/"+id+".json", func(x *Request) error {
		if x.Status == StatusGranting {
			x.Policy.Version = rec.Version
			x.end(s.now(), StatusApplied, fmt.Sprintf("version %d is the policy now", rec.Version))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.Log.Info("policy applied", "event", "policy.applied", "request", id, "version", rec.Version, "by", rec.By)
	if applied, err := ParsePolicy([]byte(rec.YAML)); err == nil {
		// What the admins were shown as a note when they decided is said again where the
		// operator reads: a target whose every request will fail is worth a line in the log.
		for _, t := range applied.Targets {
			for _, note := range t.ExtraNotes() {
				s.Log.Warn("an extra permission of a target", "event", "policy.extra", "target", t.Name, "warning", note)
			}
		}
	}
	if announce && s.Notify != nil {
		s.Notify(ctx, out, fmt.Sprintf("upds: policy version %d is in force, approved by %s.", rec.Version, strings.Join(rec.By, ", ")))
	}
	return out, nil
}

// sweepPolicy settles a proposal left applying by an instance that stopped half way: applied if
// the version it would have become is its own (current, or kept in the history after a later
// version replaced it), failed otherwise.
func (s *Service) sweepPolicy(ctx context.Context, r *Request) error {
	var rec PolicyRecord
	if _, err := getJSON(ctx, s.Store, policyKey, &rec); err != nil {
		return err
	}
	if rec.Version != r.Policy.From+1 {
		rec = PolicyRecord{}
		if _, err := getJSON(ctx, s.Store, policyVersionKey(r.Policy.From+1), &rec); err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
	}
	if rec.Proposal == r.ID {
		_, err := s.recordApplied(ctx, r.ID, &rec, false)
		return err
	}
	_, err := s.fail(ctx, r.ID, errors.New("applying the policy did not finish; propose again"))
	return err
}

func hexCommit(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func proposer(r *Request) string {
	parts := []string{r.Repository()}
	if v := r.Run["ref"]; v != "" {
		parts = append(parts, v)
	}
	if v := r.Run["sha"]; v != "" {
		parts = append(parts, "at "+v)
	}
	if v := r.Actor(); v != "" {
		parts = append(parts, "by "+v)
	}
	return strings.Join(parts, " ")
}

// Weakens counts the notes that loosen the policy.
func (c *PolicyChange) Weakens() int {
	n := 0
	for _, note := range c.Notes {
		if note.Weakens {
			n++
		}
	}
	return n
}
