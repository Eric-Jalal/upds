package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// The comment flow (/upds plan, /upds apply, /upds unlock on a pull request) holds a target for
// one pull request at a time. /upds plan takes the lock and records the plan it made; with
// require_lock on the target, the broker grants an apply only for that plan, of that pull request.
// /upds unlock, the pull request closing, or the lock's expiry let it go.

// Lock holds a target for a pull request.
type Lock struct {
	Target string `json:"target"`
	Repo   string `json:"repository"`
	PR     int    `json:"pr"`
	// HeadSHA is the pull request's head when the lock was taken or the plan made.
	HeadSHA string `json:"head_sha"`
	// Run is the run that took the lock (from its token): only it may keep a plan in it, once.
	Run string `json:"run,omitempty"`
	// PlanSHA256 and PlanRun: the saved plan /upds plan made, and the run that made it.
	// PlanPermissions is the digest of the permissions the broker derived from it (and
	// PlanPermissionCount their number): an apply must need exactly those.
	PlanSHA256          string    `json:"plan_sha256,omitempty"`
	PlanRun             string    `json:"plan_run,omitempty"`
	PlanPermissions     string    `json:"plan_permissions,omitempty"`
	PlanPermissionCount int       `json:"plan_permission_count,omitempty"`
	By                  string    `json:"by,omitempty"`
	Created             time.Time `json:"created"`
	Updated             time.Time `json:"updated"`
	Expires             time.Time `json:"expires"`
}

// LockTTL is how long a lock lasts without a new plan.
const LockTTL = 7 * 24 * time.Hour

func lockKey(target string) string { return "locks/" + target + ".json" }

// planKey is where a saved plan is kept, sealed with the broker key: a plan holds sensitive
// values in the clear, so it is kept here rather than as a CI artifact anyone who can read the
// repository could download.
func planKey(target, sha string) string { return "plans/" + target + "/" + sha + ".bin" }

// forgetPlan deletes a saved plan the lock no longer names (best effort; the bucket's lifecycle
// removes any left behind).
func (s *Service) forgetPlan(ctx context.Context, target, sha string) {
	if sha != "" {
		s.Store.Delete(ctx, planKey(target, sha))
	}
}

// LockInput names the pull request and its head; for RecordPlan, the plan too.
type LockInput struct {
	PR         int    `json:"pr"`
	HeadSHA    string `json:"head_sha"`
	PlanSHA256 string `json:"plan_sha256,omitempty"`
	// Force releases a lock another pull request holds.
	Force bool `json:"force,omitempty"`
	// perms and permCount: the permissions the broker derived from the plan (never from the
	// caller).
	perms     string
	permCount int
}

// lockCaller verifies the pipeline's token and that it may act on the target, as for a request.
func (s *Service) lockCaller(ctx context.Context, token, target string) (map[string]string, *Target, error) {
	claims, err := s.Verifiers.Verify(ctx, token)
	if err != nil {
		return nil, nil, refuse(401, "%v", err)
	}
	run := flatten(claims)
	p, err := s.Policy(ctx)
	if err != nil {
		return nil, nil, err
	}
	t := p.Target(target)
	if t == nil {
		return nil, nil, refuse(404, "no target %q", target)
	}
	if ok, why := t.Matches(run); !ok {
		return nil, nil, refuse(403, "this pipeline may not act on target %q: %s", target, why)
	}
	return run, t, nil
}

func checkLockInput(in LockInput, withPlan bool) error {
	switch {
	case in.PR <= 0:
		return refuse(400, "pr: the pull request's number")
	case !hexCommit(in.HeadSHA):
		return refuse(400, "head_sha: the pull request's head commit")
	case withPlan && !hexPattern(in.PlanSHA256):
		return refuse(400, "plan_sha256: the hex SHA-256 of the saved plan")
	}
	return nil
}

// live reports whether a lock still holds.
func (l *Lock) live(now time.Time) bool { return l != nil && now.Before(l.Expires) }

// GetLock returns a target's lock, or nil when nobody holds it.
func (s *Service) GetLock(ctx context.Context, token, target string) (*Lock, error) {
	if _, _, err := s.lockCaller(ctx, token, target); err != nil {
		return nil, err
	}
	l, _, err := s.lock(ctx, target)
	return l, err
}

func (s *Service) lock(ctx context.Context, target string) (*Lock, string, error) {
	var l Lock
	ver, err := getJSON(ctx, s.Store, lockKey(target), &l)
	if errors.Is(err, ErrNotFound) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	if !l.live(s.now()) {
		return nil, ver, nil
	}
	return &l, ver, nil
}

// TakeLock holds a target for a pull request. A pull request that holds it already refreshes it
// (and a new head forgets the plan made for the old one); another pull request's live lock is
// refused with who holds it.
func (s *Service) TakeLock(ctx context.Context, token, target string, in LockInput) (*Lock, error) {
	run, _, err := s.lockCaller(ctx, token, target)
	if err != nil {
		return nil, err
	}
	if err := checkLockInput(in, false); err != nil {
		return nil, err
	}
	old := ""
	l, err := s.writeLock(ctx, target, func(l *Lock, now time.Time) error {
		old = ""
		switch {
		case l.PR == 0:
			*l = Lock{Target: target, Repo: run["repository"], PR: in.PR, Created: now}
		case l.PR != in.PR || l.Repo != run["repository"]:
			return refuse(409, "target %s is held by pull request #%d of %s since %s; run /upds unlock there, or wait until %s",
				target, l.PR, l.Repo, l.Created.Format(time.RFC3339), l.Expires.Format(time.RFC3339))
		}
		if l.HeadSHA != in.HeadSHA {
			old = l.PlanSHA256
			l.HeadSHA, l.PlanSHA256, l.PlanRun = in.HeadSHA, "", ""
		}
		l.By, l.Run = run["actor"], runOf(run)
		return nil
	})
	if err == nil {
		s.forgetPlan(ctx, target, old)
	}
	return l, err
}

// runOf names a run (and its attempt) from its token's claims.
func runOf(run map[string]string) string {
	id := run["run_id"] + run["pipeline_id"]
	if a := run["run_attempt"]; a != "" {
		id += "/" + a
	}
	return id
}

// planOK says why a run may not keep a plan in a lock, or "" if it may: the lock must be held by
// the pull request at that head, taken by this run, which has not kept a plan in it yet.
func planOK(l *Lock, run map[string]string, in LockInput) string {
	switch {
	case l == nil || l.PR != in.PR || l.Repo != run["repository"]:
		return fmt.Sprintf("pull request #%d does not hold this target; run /upds plan again", in.PR)
	case l.HeadSHA != in.HeadSHA:
		return fmt.Sprintf("pull request #%d has new commits since the lock was taken; run /upds plan again", in.PR)
	case l.Run == "" || l.Run != runOf(run):
		return "only the run that took the lock keeps a plan in it; run /upds plan again"
	case l.PlanRun == l.Run:
		return "this run has kept a plan already; a second one is refused (run /upds plan again)"
	}
	return ""
}

// RecordPlan records the plan /upds plan made, for the pull request that holds the lock at that
// head, from the run that took it.
func (s *Service) RecordPlan(ctx context.Context, token, target string, in LockInput) (*Lock, error) {
	run, _, err := s.lockCaller(ctx, token, target)
	if err != nil {
		return nil, err
	}
	if err := checkLockInput(in, true); err != nil {
		return nil, err
	}
	old := ""
	l, err := s.writeLock(ctx, target, func(l *Lock, now time.Time) error {
		cur := l
		if l.PR == 0 {
			cur = nil
		}
		if why := planOK(cur, run, in); why != "" {
			return refuse(409, "%s", why)
		}
		old = l.PlanSHA256
		l.PlanSHA256, l.PlanRun, l.By = in.PlanSHA256, runOf(run), run["actor"]
		l.PlanPermissions, l.PlanPermissionCount = in.perms, in.permCount
		return nil
	})
	if err == nil && old != in.PlanSHA256 {
		s.forgetPlan(ctx, target, old)
	}
	return l, err
}

// StorePlan keeps the saved plan /upds plan made, sealed, and records it in the lock of the pull
// request that holds the target at that head. The broker computes the plan's SHA-256 itself, and
// derives from the plan's JSON the permissions an apply of it needs: an apply must need exactly
// those. A run keeps a plan for a target once, ever (a marker no lock operation resets), so code
// of the pull request cannot replace the plan after it was shown.
func (s *Service) StorePlan(ctx context.Context, keys *Keys, token, target string, in LockInput, plan, planJSON []byte) (*Lock, error) {
	sum := sha256.Sum256(plan)
	in.PlanSHA256 = hex.EncodeToString(sum[:])
	if err := s.MayStorePlan(ctx, token, target, in); err != nil {
		return nil, err
	}
	run, t, err := s.lockCaller(ctx, token, target)
	if err != nil {
		return nil, err
	}
	probe := &Request{Run: run, TTL: int64(time.Duration(t.TTL) / time.Second)}
	rep, err := s.derive(t, CreateInput{Phase: PhaseApply, Plan: planJSON, PlanSHA256: in.PlanSHA256}, probe)
	if err != nil {
		return nil, err
	}
	if err := s.fill(t, probe, rep); err != nil {
		s.Log.Warn("plan refused", "event", "request.refused", "target", t.Name, "reason", err.Error(), "sub", run["sub"])
		return nil, err
	}
	in.perms, in.permCount = permissionsDigest(probe.Permissions), len(probe.Permissions)
	if _, err := s.Store.Put(ctx, "runs/plan-"+target+"-"+runOf(run)+".json", []byte("{}"), ""); errors.Is(err, ErrConflict) {
		return nil, refuse(409, "this run has kept a plan already; a second one is refused (run /upds plan again)")
	} else if err != nil {
		return nil, err
	}
	sealed, err := keys.SealBytes(plan, "plan:"+target+":"+in.PlanSHA256)
	if err != nil {
		return nil, err
	}
	if _, err := s.Store.Put(ctx, planKey(target, in.PlanSHA256), sealed, ""); err != nil && !errors.Is(err, ErrConflict) {
		return nil, err
	}
	return s.RecordPlan(ctx, token, target, in)
}

// MayStorePlan checks, before a plan is read, that this run may keep one in the target's lock.
func (s *Service) MayStorePlan(ctx context.Context, token, target string, in LockInput) error {
	run, _, err := s.lockCaller(ctx, token, target)
	if err != nil {
		return err
	}
	if in.PlanSHA256 == "" {
		in.PlanSHA256 = strings.Repeat("0", 64) // the plan is not read yet
	}
	if err := checkLockInput(in, true); err != nil {
		return err
	}
	l, _, err := s.lock(ctx, target)
	if err != nil {
		return err
	}
	if why := planOK(l, run, in); why != "" {
		return refuse(409, "%s", why)
	}
	return nil
}

// FetchPlan returns the saved plan of the pull request that holds the target.
func (s *Service) FetchPlan(ctx context.Context, keys *Keys, token, target string, pr int) ([]byte, string, error) {
	l, err := s.GetLock(ctx, token, target)
	if err != nil {
		return nil, "", err
	}
	if l == nil || l.PR != pr || l.PlanSHA256 == "" {
		return nil, "", refuse(404, "no plan recorded for pull request #%d on target %s: run /upds plan", pr, target)
	}
	sealed, _, err := s.Store.Get(ctx, planKey(target, l.PlanSHA256))
	if errors.Is(err, ErrNotFound) {
		return nil, "", refuse(404, "the plan of pull request #%d is gone: run /upds plan again", pr)
	}
	if err != nil {
		return nil, "", err
	}
	plan, err := keys.OpenBytes(sealed, "plan:"+target+":"+l.PlanSHA256)
	if err != nil {
		return nil, "", err
	}
	if sum := sha256.Sum256(plan); hex.EncodeToString(sum[:]) != l.PlanSHA256 {
		return nil, "", errors.New("the stored plan does not match its digest")
	}
	return plan, l.PlanSHA256, nil
}

// writeLock changes a target's lock (an expired one counts as none) and extends it.
func (s *Service) writeLock(ctx context.Context, target string, fn func(*Lock, time.Time) error) (*Lock, error) {
	for attempt := 0; attempt < 10; attempt++ {
		cur, ver, err := s.lock(ctx, target)
		if err != nil {
			return nil, err
		}
		l := Lock{}
		if cur != nil {
			l = *cur
		}
		now := s.now()
		if err := fn(&l, now); err != nil {
			return nil, err
		}
		l.Updated, l.Expires = now, now.Add(LockTTL)
		if _, err := putJSON(ctx, s.Store, lockKey(target), &l, ver); errors.Is(err, ErrConflict) {
			continue
		} else if err != nil {
			return nil, err
		}
		s.Log.Info("lock", "event", "lock.written", "target", target, "pr", l.PR, "repository", l.Repo, "plan", l.PlanSHA256 != "")
		return &l, nil
	}
	return nil, ErrConflict
}

// ReleaseLock lets a target go: the pull request that holds it, or any (force) for a lock left
// behind. Releasing a lock nobody holds is not an error.
func (s *Service) ReleaseLock(ctx context.Context, token, target string, in LockInput) error {
	run, _, err := s.lockCaller(ctx, token, target)
	if err != nil {
		return err
	}
	for attempt := 0; attempt < 10; attempt++ {
		cur, ver, err := s.lock(ctx, target)
		if err != nil {
			return err
		}
		if cur == nil {
			return nil // free (an expired lock counts as none, and is overwritten when taken)
		}
		if !in.Force && (cur.PR != in.PR || cur.Repo != run["repository"]) {
			return refuse(409, "target %s is held by pull request #%d of %s, not #%d (force releases it)", target, cur.PR, cur.Repo, in.PR)
		}
		// Released by overwriting with an expired lock: a conditional write, so a lock taken in
		// between is not lost.
		gone := *cur
		gone.Expires, gone.Updated = s.now(), s.now()
		if _, err := putJSON(ctx, s.Store, lockKey(target), &gone, ver); errors.Is(err, ErrConflict) {
			continue
		} else if err != nil {
			return err
		}
		s.forgetPlan(ctx, target, cur.PlanSHA256)
		s.Log.Info("lock released", "event", "lock.released", "target", target, "pr", cur.PR, "by", run["actor"], "force", in.Force)
		return nil
	}
	return ErrConflict
}

// permissionsDigest is the digest of a sorted permission list.
func permissionsDigest(perms []string) string { return digest(strings.Join(perms, "\n")) }

// checkLock binds a request of a target with require_lock to its lock: held by the request's
// pull request, and for an apply, with the plan /upds plan recorded. It returns the lock (nil
// without require_lock).
func (s *Service) checkLock(ctx context.Context, t *Target, run map[string]string, in CreateInput) (*Lock, error) {
	if !t.RequireLock {
		return nil, nil
	}
	l, _, err := s.lock(ctx, t.Name)
	if err != nil {
		return nil, err
	}
	switch {
	case in.PR <= 0:
		return nil, refuse(409, "target %s takes requests only from /upds plan and /upds apply on a pull request (require_lock): name the pull request", t.Name)
	case l == nil:
		return nil, refuse(409, "target %s is not locked for pull request #%d: run /upds plan first", t.Name, in.PR)
	case l.PR != in.PR || l.Repo != run["repository"]:
		return nil, refuse(409, "target %s is held by pull request #%d of %s", t.Name, l.PR, l.Repo)
	case in.Phase == PhaseApply || in.Phase == "":
		if l.PlanSHA256 == "" || l.PlanSHA256 != in.PlanSHA256 {
			return nil, refuse(409, "the plan is not the one /upds plan recorded for pull request #%d: run /upds plan again", in.PR)
		}
	}
	return l, nil
}

// samePermissions refuses an apply whose permissions are not exactly those the broker derived
// from the plan /upds plan kept: the plan JSON is made again in the apply's job, by code of the
// pull request, and must not ask for more (or other) than what was shown.
func samePermissions(l *Lock, r *Request) error {
	if l == nil || r.Phase != PhaseApply || l.PlanPermissions == "" {
		return nil
	}
	if permissionsDigest(r.Permissions) != l.PlanPermissions {
		return refuse(409, "this apply needs %d permissions, not the %d of the plan /upds plan kept: run /upds plan again", len(r.Permissions), l.PlanPermissionCount)
	}
	return nil
}

// prURL links to the pull request of a request, for GitHub runs.
func (r *Request) prURL() string {
	if r.PR == 0 || r.Run["iss"] != "https://token.actions.githubusercontent.com" || r.Run["repository"] == "" {
		return ""
	}
	return fmt.Sprintf("https://github.com/%s/pull/%d", r.Run["repository"], r.PR)
}
