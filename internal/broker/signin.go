package broker

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"
	"time"

	"github.com/Eric-Jalal/upds/internal/github"
)

// SignIn is the sign-in with GitHub: it proves which GitHub user is at the browser.
type SignIn interface {
	AuthorizeURL(redirect, state, challenge string) string
	Exchange(ctx context.Context, code, verifier, redirect string) (*github.User, error)
}

const signInCookie = "upds_signin"

func (s *Server) signInRedirect() string { return s.Svc.Config.PublicURL + "/enroll/github/callback" }

// signInStart sends the person to GitHub. The PKCE verifier stays in a single-use server session;
// a cookie ties the answer to this browser, and the state ties it to this session.
func (s *Server) signInStart(w http.ResponseWriter, r *http.Request) {
	if s.SignIn == nil {
		s.message(w, 404, "Not available", "This broker has no sign-in with GitHub. Ask an operator for an enrollment link.")
		return
	}
	method := r.URL.Query().Get("method")
	if method == "" {
		method = "passkey"
	}
	if method != "passkey" && method != "totp" {
		s.message(w, 400, "Unknown method", "Choose a passkey or a one-time code app.")
		return
	}
	verifier, challenge := github.PKCE()
	sealed, err := s.Keys.Seal(verifier, "signin")
	if err != nil {
		s.message(w, 500, "Error", "The sign-in could not start.")
		return
	}
	state := newToken(16)
	id, err := s.newCeremony(r.Context(), &ceremony{Kind: "signin", Nonce: state, Method: method, Secret: sealed})
	if err != nil {
		s.message(w, 500, "Error", "The sign-in could not start.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: signInCookie, Value: id, Path: "/enroll/github", MaxAge: int(ceremonyTTL / time.Second),
		HttpOnly: true, Secure: strings.HasPrefix(s.Svc.Config.PublicURL, "https://"), SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, s.SignIn.AuthorizeURL(s.signInRedirect(), state, challenge), http.StatusSeeOther)
}

// signInCallback takes GitHub's answer, finds the approver this GitHub user is, and shows the
// enrollment page for their first passkey or code.
func (s *Server) signInCallback(w http.ResponseWriter, r *http.Request) {
	if s.SignIn == nil {
		s.message(w, 404, "Not available", "This broker has no sign-in with GitHub.")
		return
	}
	ctx := r.Context()
	http.SetCookie(w, &http.Cookie{Name: signInCookie, Value: "", Path: "/enroll/github", MaxAge: -1, HttpOnly: true,
		Secure: strings.HasPrefix(s.Svc.Config.PublicURL, "https://"), SameSite: http.SameSiteLaxMode})
	ck, err := r.Cookie(signInCookie)
	if err != nil {
		s.message(w, 400, "Sign-in not recognised", "The sign-in expired or was started in another browser. Start again from /enroll.")
		return
	}
	c, err := s.takeCeremony(ctx, ck.Value, "signin")
	if err != nil {
		s.message(w, 400, "Sign-in not recognised", "The sign-in expired or was used already. Start again from /enroll.")
		return
	}
	q := r.URL.Query()
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(c.Nonce)) != 1 {
		s.message(w, 400, "Sign-in not recognised", "The answer from GitHub does not belong to this sign-in. Start again from /enroll.")
		return
	}
	if q.Get("error") != "" || q.Get("code") == "" {
		s.message(w, 400, "Sign-in cancelled", "GitHub did not sign you in. Start again from /enroll.")
		return
	}
	verifier, err := s.Keys.Open(c.Secret, "signin")
	if err != nil {
		s.message(w, 500, "Error", "The sign-in could not be checked.")
		return
	}
	user, err := s.SignIn.Exchange(ctx, q.Get("code"), verifier, s.signInRedirect())
	if err != nil {
		s.Svc.Log.Warn("github sign-in failed", "event", "signin.failed", "error", err.Error())
		s.message(w, 403, "Sign-in failed", "GitHub did not confirm the sign-in. Start again from /enroll.")
		return
	}
	p, err := s.Svc.Policy(ctx)
	if err != nil {
		s.message(w, statusOf(err), "Not available", err.Error())
		return
	}
	name, err := s.Svc.approverForGitHub(ctx, p, user.Login, user.ID)
	if err == nil {
		err = s.firstFactor(ctx, name, user.ID)
	}
	if err != nil {
		s.Svc.Log.Info("sign-in refused", "event", "signin.refused", "github", user.Login, "reason", err.Error())
		s.message(w, statusOf(err), "Cannot enroll", err.Error())
		return
	}
	e := Enrollment{Approver: name, Method: c.Method, Expires: s.Svc.now().Add(15 * time.Minute), Nonce: NewNonce(),
		GitHubID: user.ID, GitHubLogin: user.Login}
	s.Svc.Log.Info("signed in", "event", "signin.ok", "github", user.Login, "approver", name)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.tmpl.ExecuteTemplate(w, "enroll.html", map[string]any{"E": &e, "Token": s.Keys.EnrollToken(e), "Host": s.wa.Config.RPID})
}
