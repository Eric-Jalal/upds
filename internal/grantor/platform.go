package grantor

import (
	"context"
	"fmt"
	"time"

	"github.com/Eric-Jalal/upds/internal/grant"
	"github.com/Eric-Jalal/upds/internal/order"
)

// Platform writes and removes grants where the grantor runs. It is given the grantor's own
// configuration, never the order's word, for where a grant goes.
type Platform interface {
	// Write writes the grant of an order under the id and says where it wrote it. Writing the
	// same id again is safe.
	Write(ctx context.Context, c *Config, o *order.Order, id, reason string, now time.Time) (*grant.Record, string, error)
	// Remove takes a grant away. A grant that is gone already is not an error.
	Remove(ctx context.Context, rec *grant.Record) error
}

// OnAWS grants through an inline policy on the configured role.
type OnAWS struct{ API *grant.AWS }

// Write implements Platform.
func (p OnAWS) Write(ctx context.Context, c *Config, o *order.Order, id, reason string, now time.Time) (*grant.Record, string, error) {
	rec, err := p.API.Grant(ctx, grant.AWSRequest{
		ID: id, Role: c.AWS.Role, PolicyName: c.slotName(o.Slot), Actions: o.Permissions,
		TTL: o.Expires.Sub(now.UTC().Truncate(time.Second)), Reason: reason,
	})
	if err != nil {
		return nil, "", err
	}
	return rec, fmt.Sprintf("inline policy %s on role %s", rec.PolicyName, rec.Role), nil
}

// Remove implements Platform.
func (p OnAWS) Remove(ctx context.Context, rec *grant.Record) error { return p.API.Revoke(ctx, rec) }

// OnGCP grants through a custom role of the configured project, bound to the member until the
// grant ends.
type OnGCP struct{ API *grant.GCP }

// Write implements Platform.
func (p OnGCP) Write(ctx context.Context, c *Config, o *order.Order, id, reason string, now time.Time) (*grant.Record, string, error) {
	rec, err := p.API.Grant(ctx, grant.GCPRequest{
		ID: id, Project: c.GCP.Project, Member: o.Grantee, RoleID: c.slotName(o.Slot), Permissions: o.Permissions,
		TTL: o.Expires.Sub(now.UTC().Truncate(time.Second)), Reason: reason,
	})
	if err != nil {
		return nil, "", err
	}
	where := fmt.Sprintf("role %s bound to %s", rec.Role, rec.Member)
	if n := len(rec.NotGranted); n > 0 {
		where += fmt.Sprintf(". %d permission(s) apply above the project and were left out", n)
	}
	return rec, where, nil
}

// Remove implements Platform.
func (p OnGCP) Remove(ctx context.Context, rec *grant.Record) error {
	_, err := p.API.Revoke(ctx, rec)
	return err
}
