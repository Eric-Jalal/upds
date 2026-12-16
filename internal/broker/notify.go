package broker

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"time"
)

// Notifier announces requests to chat webhooks and phone push topics. Delivery is best effort:
// the approval link is also printed in the pipeline's log.
type Notifier struct {
	Config NotifyConfig
	Client *http.Client
	Log    *slog.Logger
	// ApproveURL builds the link for a request.
	ApproveURL func(id string) string
}

// Send delivers a message about a request (or, with r nil, about the broker, such as an
// enrollment) to every configured destination, in the background.
func (n *Notifier) Send(ctx context.Context, r *Request, text string) {
	if len(n.Config.Webhooks) == 0 && len(n.Config.Ntfy) == 0 {
		return
	}
	link, title := "", "upds"
	if r != nil {
		link, title = n.ApproveURL(r.ID), "upds: approval needed"
	}
	ctx = context.WithoutCancel(ctx)
	go func() {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		body, _ := json.Marshal(map[string]string{"text": text})
		for _, u := range n.Config.Webhooks {
			n.post(ctx, u, "application/json", body, nil)
		}
		for _, u := range n.Config.Ntfy {
			headers := map[string]string{"Title": title, "Priority": "high", "Tags": "key"}
			if link != "" {
				headers["Click"] = link
			}
			n.post(ctx, u, "text/plain", []byte(text), headers)
		}
	}()
}

func (n *Notifier) post(ctx context.Context, u, contentType string, body []byte, headers map[string]string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", contentType)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := n.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		n.Log.Warn("notification failed", "event", "notify.failed", "error", err.Error())
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		n.Log.Warn("notification refused", "event", "notify.failed", "status", resp.StatusCode)
	}
}
