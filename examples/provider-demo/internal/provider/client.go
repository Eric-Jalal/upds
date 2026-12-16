package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
)

// client talks to the demo cloud with the provider's bearer token.
type client struct {
	base  string
	token string
	http  *http.Client
}

var errNotFound = errors.New("not found")

func (c *client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return errNotFound
	case resp.StatusCode >= 300:
		return fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, bytes.TrimSpace(raw))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// Missing implements sdk.Checker against the cloud's permission test, which, like Google's
// testIamPermissions, needs no permission itself.
func (c *client) Missing(ctx context.Context, perms []string) ([]string, error) {
	var out struct {
		Permissions []string `json:"permissions"`
	}
	if err := c.do(ctx, http.MethodPost, "/v1/permissions:test", map[string]any{"permissions": perms}, &out); err != nil {
		return nil, err
	}
	held := map[string]bool{}
	for _, p := range out.Permissions {
		held[p] = true
	}
	var missing []string
	for _, p := range perms {
		if !held[p] {
			missing = append(missing, p)
		}
	}
	sort.Strings(missing)
	return missing, nil
}
