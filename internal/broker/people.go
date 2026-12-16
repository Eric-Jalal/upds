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
		// name to another login, they are not this approver's (reset the name to hand it over).
		if rec.GitHubID != 0 && !strings.EqualFold(rec.GitHubLogin, a.Login) {
			s.Log.Warn("approver name held by another GitHub user", "event", "approver.mismatch", "approver", name,
				"enrolled_as", rec.GitHubLogin, "policy_login", a.Login)
			return nil, nil
		}
		return &person{Name: name, Login: a.Login, ID: rec.GitHubID, Named: true}, nil
	}
	if len(p.Teams) == 0 || rec.GitHubID == 0 {
		return nil, nil
	}
	return s.teamMember(ctx, p, name, rec.GitHubID)
}

// teamMember returns the person with this GitHub user ID if they are in one of the policy's
// teams, else nil.
func (s *Service) teamMember(ctx context.Context, p *Policy, name string, id int64) (*person, error) {
	if len(p.Teams) == 0 {
		return nil, nil
	}
	if s.Teams == nil {
		return nil, refuse(503, "the policy names GitHub teams, and this broker has no GitHub App configured")
	}
	who := &person{Name: name, ID: id, Teams: map[string]bool{}}
	for _, team := range p.Teams {
		members, err := s.Teams.Members(ctx, team)
		if err != nil {
			s.Log.Warn("github team unreadable", "event", "github.team_failed", "team", team, "error", err.Error())
			return nil, refuse(503, "cannot read GitHub team %s now, so nobody can be checked against it; try again shortly", team)
		}
		if login, ok := members[id]; ok {
			who.Teams[team] = true
			who.Login = login
		}
	}
	if len(who.Teams) == 0 {
		return nil, nil
	}
	return who, nil
}

// approverForGitHub returns the approver name a GitHub user signs in as: the named approver with
// that login, or, for a member of an approver team, their login in lower case.
func (s *Service) approverForGitHub(ctx context.Context, p *Policy, login string, id int64) (string, error) {
	for _, a := range p.Approvers {
		if a.Login != "" && strings.EqualFold(a.Login, login) {
			return a.Name, nil
		}
	}
	name := strings.ToLower(login)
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

// startedBy reports whether a person started a run: by GitHub user ID when both are known (a
// login can be renamed), else by login. unknown when neither can be compared.
func startedBy(who *person, r *Request) (same, unknown bool) {
	if who.ID != 0 && r.Run["actor_id"] != "" {
		return strconv.FormatInt(who.ID, 10) == r.Run["actor_id"], false
	}
	if who.Login == "" || r.Actor() == "" {
		return false, true
	}
	return strings.EqualFold(who.Login, r.Actor()), false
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
func (s *Service) countValid(ctx context.Context, p *Policy, r *Request) (int, error) {
	n := 0
	for _, d := range r.Approvals {
		ok, err := s.mayDecide(ctx, p, r, d.Approver)
		if err != nil {
			return 0, err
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
		ok, err := s.mayDecide(ctx, p, r, name)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, name)
		}
	}
	return out, nil
}
