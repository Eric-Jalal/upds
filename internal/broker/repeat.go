package broker

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// The repeat rule.
//
// Approval by a person for every apply does not scale: a team that applies three hundred times
// a day would ask its approvers three hundred times a day, and people who are asked that often
// stop reading. Most of those applies need permissions the same target was approved for the day
// before. A target can therefore say that a request is granted without a person when everything
// it asks for was approved by people for this target a short while ago:
//
//	repeat_within: 168h
//
// It is off unless a target turns it on, and it is narrow on purpose:
//
//   - only for an apply whose permissions hold nothing risky and whose plan destroys nothing,
//   - only when all of its permissions were in one earlier request, not gathered from several,
//   - only when people approved that request, as many of them as the target asks for today and
//     each of them still an approver of the target,
//   - only while the target is what it was when they approved,
//   - and a grant made by this rule is not itself something to repeat: after the window, a
//     person is asked again.
//
// What the rule does not look at is the plan. People approved a set of permissions for a change
// they could see. A repeat gives the same permissions, or fewer, to a change nobody at the
// approval service looked at. That is the trade the rule makes, and why it is the target's own
// choice.

// MaxRepeat is the longest a target may let an approval stand for later requests.
const MaxRepeat = 30 * 24 * time.Hour

// approved is what the service keeps of a request that people approved, for the repeat rule.
type approved struct {
	Request string `json:"request"`
	// Digest is the target's digest when the request was made. A target that changed since is
	// another target.
	Digest      string    `json:"digest"`
	Permissions []string  `json:"permissions"`
	Approvers   []string  `json:"approvers"` // people, never the policy
	At          time.Time `json:"at"`        // when the grant they approved was made
}

func approvedKey(target, id string) string { return "approved/" + target + "/" + id + ".json" }

// people returns the approvers of a request who are persons.
func people(r *Request) (names []string) {
	for _, d := range r.Approvals {
		if d.Approver != "policy" {
			names = append(names, d.Approver)
		}
	}
	return names
}

// remember writes down that people approved an apply and that its grant was made, so that a
// later request for the same permissions or fewer may be granted as a repeat. A grant made by a
// rule is not written down: a repeat must not stand in for an approval.
func (s *Service) remember(ctx context.Context, r *Request) {
	names := people(r)
	if r.Kind == KindPolicy || r.Phase != PhaseApply || len(names) == 0 {
		return
	}
	perms := append([]string{}, r.Permissions...)
	sort.Strings(perms)
	// The time counts from now, when the grant was made: the moment the approval took effect.
	a := approved{Request: r.ID, Digest: r.TargetDigest, Permissions: perms, Approvers: names, At: s.now()}
	if _, err := putJSON(ctx, s.Store, approvedKey(r.Target, r.ID), a, ""); err != nil {
		// The grant stands. Only a later repeat is lost, and a person is asked then.
		s.Log.Warn("an approval could not be kept for the repeat rule", "event", "repeat.unrecorded", "request", r.ID, "error", err.Error())
	}
}

// repeatable reports whether the repeat rule may decide a request at all: an apply with nothing
// risky in its permissions and nothing destroyed by its plan.
func repeatable(r *Request) bool {
	return r.Kind != KindPolicy && r.Phase == PhaseApply && len(r.Permissions) > 0 && r.Risky == 0 && len(r.Destructive) == 0
}

// repeatOf finds an earlier request of the target that people approved within the window and
// that held every permission this one asks for. It returns nil when there is none.
//
// The earlier approval is held to today's rules: the target must not have changed, as many of
// its approvers as the target asks for now must still be approvers, and on a target with
// distinct_approver the one who started this run does not count among them. What cannot be
// checked does not count.
func (s *Service) repeatOf(ctx context.Context, p *Policy, t *Target, r *Request, within time.Duration) *approved {
	if within <= 0 || !repeatable(r) {
		return nil
	}
	keys, err := s.Store.List(ctx, "approved/"+t.Name+"/")
	if err != nil {
		s.Log.Warn("the approvals kept for the repeat rule could not be read", "event", "repeat.unread", "target", t.Name, "error", err.Error())
		return nil
	}
	now := s.now()
	var found *approved
	for _, key := range keys {
		var a approved
		if _, err := getJSON(ctx, s.Store, key, &a); err != nil {
			continue
		}
		if now.Sub(a.At) > MaxRepeat {
			_ = s.Store.Delete(ctx, key) // older than any target may let an approval stand
			continue
		}
		if now.Sub(a.At) > within || a.At.After(now) || a.Digest != r.TargetDigest || a.Request == r.ID {
			continue
		}
		if !holdsAll(a.Permissions, r.Permissions) || !s.stillApproved(ctx, p, t, r, &a) {
			continue
		}
		if found == nil || a.At.After(found.At) {
			found = &a
		}
	}
	return found
}

// holdsAll reports whether every permission that is asked for is among the ones that were
// approved. The approved ones are sorted.
func holdsAll(approvedPerms, asked []string) bool {
	for _, perm := range asked {
		if _, ok := slices.BinarySearch(approvedPerms, perm); !ok {
			return false
		}
	}
	return true
}

// stillApproved reports whether an earlier approval would pass today: enough of the people who
// gave it may still decide on the target, and none of those counted started this run where the
// target asks for an approver other than the starter.
func (s *Service) stillApproved(ctx context.Context, p *Policy, t *Target, r *Request, a *approved) bool {
	valid := 0
	for _, name := range a.Approvers {
		who, err := s.person(ctx, p, name)
		if err != nil || !p.MayDecide(t, who) {
			continue
		}
		if t.DistinctApprover {
			same, unknown := s.startedBy(who, r)
			if unknown {
				return false // who started this run cannot be told, so nobody's approval stands for it
			}
			if same {
				continue
			}
		}
		valid++
	}
	return valid >= t.Approvals && valid > 0
}

// repeatNote says in words what a repeat rests on, for the request's history.
func repeatNote(a *approved) string {
	return fmt.Sprintf("granted without a person as a repeat: everything it asks for was approved in request %s by %s on %s",
		a.Request, strings.Join(a.Approvers, ", "), a.At.UTC().Format("2006-01-02 15:04 UTC"))
}

// forgetApprovals removes the approvals kept for the repeat rule that are older than any target
// may let one stand.
func (s *Service) forgetApprovals(ctx context.Context) error {
	keys, err := s.Store.List(ctx, "approved/")
	if err != nil {
		return err
	}
	now := s.now()
	for _, key := range keys {
		var a approved
		if _, err := getJSON(ctx, s.Store, key, &a); err != nil || now.Sub(a.At) > MaxRepeat {
			_ = s.Store.Delete(ctx, key)
		}
	}
	return nil
}
