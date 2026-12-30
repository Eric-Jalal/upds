package broker

import (
	"context"
	"errors"
	"strconv"
	"strings"
)

// Approvers come from two places in the policy: named approvers (approvers:), and the members of
// GitHub teams (teams:), who are approvers while they are in the team. A team member enrolls by
// signing in with GitHub; the broker records their GitHub user ID, and checks the team for that
// ID at every decision (the list is at most a minute old). Their approver name is their GitHub
// login in lower case at enrollment.

// TeamDirectory says who is in a GitHub team ("org/slug"): user ID to login (lower case).
type TeamDirectory interface {
	Members(ctx context.Context, team string) (map[int64]string, error)
}

// person is someone who may decide under a policy.
type person struct {
	Name string
	// Login is their CI login now; ID their GitHub user ID, when known.
	Login string
	ID    int64
	Named bool
	// Teams are the policy's approver teams they are in.
	Teams map[string]bool
	// Enrolment says which enrolment the name stands for now (see Service.enrolment).
	Enrolment string
}

// person resolves an approver name under a policy: nil when the name is no approver now.
func (s *Service) person(ctx context.Context, p *Policy, name string) (*person, error) {
	if !namePattern.MatchString(name) {
		return nil, nil
	}
	var rec Approver
	if _, err := getJSON(ctx, s.Store, approverKey(name), &rec); err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if a := p.Approver(name); a != nil {
		// The factors under this name were enrolled by a GitHub user: if the policy now gives the
		// name to another login or user, they are not this approver's (reset the name to hand it
		// over).
		if rec.GitHubID != 0 && (!strings.EqualFold(rec.GitHubLogin, a.Login) || a.GitHubID != 0 && a.GitHubID != rec.GitHubID) {
			s.Log.Warn("approver name held by another GitHub user", "event", "approver.mismatch", "approver", name,
				"enrolled_as", rec.GitHubLogin, "policy_login", a.Login)
			return nil, nil
		}
		id := a.GitHubID
		if id == 0 {
			id = rec.GitHubID
		}
		return &person{Name: name, Login: a.Login, ID: id, Named: true, Enrolment: enrolmentOf(&rec)}, nil
	}
	if len(p.Teams) == 0 || rec.GitHubID == 0 {
		return nil, nil
	}
	who, err := s.teamMember(ctx, p, name, rec.GitHubID)
	if who != nil {
		who.Enrolment = enrolmentOf(&rec)
	}
	return who, err
}

// teamMember returns the person with this GitHub user ID if they are in one of the policy's
// teams, else nil. A team that cannot be read is skipped; if the person is in no team that could
// be read and one could not, that is an error (503): they may be in it.
func (s *Service) teamMember(ctx context.Context, p *Policy, name string, id int64) (*person, error) {
	if len(p.Teams) == 0 {
		return nil, nil
	}
	if s.Teams == nil {
		return nil, refuse(503, "the policy names GitHub teams, and this broker has no GitHub App configured")
	}
	who := &person{Name: name, ID: id, Teams: map[string]bool{}}
	var unread []string
	for _, team := range p.Teams {
		members, err := s.Teams.Members(ctx, team)
		if err != nil {
			s.Log.Warn("github team unreadable", "event", "github.team_failed", "team", team, "error", err.Error())
			unread = append(unread, team)
			continue
		}
		if login, ok := members[id]; ok {
			who.Teams[team] = true
			who.Login = login
		}
	}
	switch {
	case len(who.Teams) > 0:
		// Unreadable teams count as not containing them: fewer rights, never more.
		return who, nil
	case len(unread) > 0:
		return nil, refuse(503, "cannot read GitHub team %s now, so %s cannot be checked; try again shortly", strings.Join(unread, ", "), name)
	}
	return nil, nil
}

// approverForGitHub returns the approver name a GitHub user signs in as: the named approver with
// that login, or, for a member of an approver team, their login in lower case.
func (s *Service) approverForGitHub(ctx context.Context, p *Policy, login string, id int64) (string, error) {
	for _, a := range p.Approvers {
		if a.GitHubID != 0 && a.GitHubID == id {
			return a.Name, nil
		}
	}
	for _, a := range p.Approvers {
		switch {
		case a.Login == "" || !strings.EqualFold(a.Login, login):
		case a.GitHubID != 0:
			return "", refuse(403, "%s is pinned to another GitHub user (github_id): this account cannot enroll as them", a.Name)
		default:
			// A login alone does not prove who it is (it can be freed by a rename and claimed):
			// a named approver signs in only when the policy pins their GitHub user ID.
			return "", refuse(403, "%s is a named approver without github_id in the policy: enroll with an operator's link, or ask the admins to add github_id", a.Name)
		}
	}
	name := strings.ToLower(login)
	if name == "policy" || name == "operator" {
		return "", refuse(409, "the approver name %s is reserved; ask the admins", name)
	}
	who, err := s.teamMember(ctx, p, name, id)
	if err != nil {
		return "", err
	}
	if who == nil {
		return "", refuse(403, "%s is not an approver here: ask to be added to the policy or to one of its approver teams", login)
	}
	if p.Approver(name) != nil || !namePattern.MatchString(name) {
		return "", refuse(409, "the approver name %s is taken in the policy by someone else; ask the admins", name)
	}
	return name, nil
}

// allows reports whether a list of approvers (names, and team:org/slug for a team's members;
// empty for every approver) includes a person.
func allows(list []string, who *person) bool {
	if who == nil {
		return false
	}
	if len(list) == 0 {
		return true
	}
	for _, e := range list {
		if team, ok := strings.CutPrefix(e, "team:"); ok {
			if who.Teams[strings.ToLower(team)] {
				return true
			}
		} else if who.Named && e == who.Name {
			return true
		}
	}
	return false
}

// MayDecide reports whether a person may decide on a target's requests.
func (p *Policy) MayDecide(t *Target, who *person) bool {
	return t != nil && allows(t.Approvers, who)
}

// IsAdmin reports whether a person may decide on changes to the policy.
func (p *Policy) IsAdmin(who *person) bool {
	return p.Admins != nil && allows(p.Admins.Approvers, who)
}

// startedBy reports whether a person started a run: the same if their GitHub user ID is the run's
// actor_id (only for runs of the GitHub the broker's app belongs to, where the IDs are the same
// people) or their login is the run's actor. unknown when neither can be compared.
func (s *Service) startedBy(who *person, r *Request) (same, unknown bool) {
	compared := false
	if who.ID != 0 && r.Run["actor_id"] != "" && s.sameGitHub(r.Run["iss"]) {
		compared = true
		if strconv.FormatInt(who.ID, 10) == r.Run["actor_id"] {
			return true, false
		}
	}
	if who.Login != "" && r.Actor() != "" {
		compared = true
		if strings.EqualFold(who.Login, r.Actor()) {
			return true, false
		}
	}
	return false, !compared
}

// sameGitHub reports whether a token issuer is the Actions of the GitHub the broker's app is on.
func (s *Service) sameGitHub(iss string) bool {
	g := s.Config.GitHub
	if g == nil {
		return false
	}
	if g.ActionsIssuer != "" {
		return iss == g.ActionsIssuer
	}
	web := strings.TrimSuffix(g.Web, "/")
	if web == "" || web == "https://github.com" {
		return iss == "https://token.actions.githubusercontent.com"
	}
	return iss == web+"/_services/token" // GitHub Enterprise Server
}

// mayDecide reports whether a named person may decide on a request under a policy: an admin for
// a policy proposal, an approver of the target for a grant.
func (s *Service) mayDecide(ctx context.Context, p *Policy, r *Request, name string) (bool, error) {
	who, err := s.person(ctx, p, name)
	if err != nil {
		return false, err
	}
	if r.Kind == KindPolicy {
		return p.IsAdmin(who), nil
	}
	return p.MayDecide(p.Target(r.Target), who), nil
}

// countValid counts the approvals of people who may still decide: a removed approver, or one who
// left the team, no longer counts.
// An approval that cannot be checked now (GitHub unreadable) does not count: fewer approvals,
// never more, and the others still decide.
func (s *Service) countValid(ctx context.Context, p *Policy, r *Request) (int, error) {
	n := 0
	for _, d := range r.Approvals {
		ok, err := s.mayDecide(ctx, p, r, d.Approver)
		if err != nil {
			s.Log.Warn("approval not counted: cannot check its approver", "event", "approval.unchecked", "request", r.ID,
				"approver", d.Approver, "error", err.Error())
			continue
		}
		if ok {
			n++
		}
	}
	return n, nil
}

// deciders lists who may still decide on a request (for the code form): named approvers, and
// enrolled team members.
func (s *Service) deciders(ctx context.Context, p *Policy, r *Request) ([]string, error) {
	names := []string{}
	seen := map[string]bool{}
	for _, a := range p.Approvers {
		names = append(names, a.Name)
		seen[a.Name] = true
	}
	if len(p.Teams) > 0 {
		keys, err := s.Store.List(ctx, "approvers/")
		if err != nil {
			return nil, err
		}
		for _, k := range keys {
			name := strings.TrimSuffix(strings.TrimPrefix(k, "approvers/"), ".json")
			if !seen[name] {
				names = append(names, name)
			}
		}
	}
	var out []string
	for _, name := range names {
		if r.Approved(name) {
			continue
		}
		// Someone who cannot be checked now (GitHub unreadable) is left out; the others stay.
		if ok, err := s.mayDecide(ctx, p, r, name); err == nil && ok {
			out = append(out, name)
		}
	}
	return out, nil
}
