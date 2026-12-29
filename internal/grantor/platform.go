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
	// Intend says where the grant of an order will be written, without touching the platform.
	// The grantor writes this down before it writes the grant, so that a grant it was stopped
	// in the middle of can still be found and removed.
	Intend(c *Config, o *order.Order, id string) *grant.Record
	// Write writes the grant of an order under the id and says where it wrote it. The grant
	// ends at the order's end, never later. Writing the same id again is safe.
	//
	// A grant is written whole or not at all. Where the platform refuses part of it, Write takes
	// back what it wrote before, and where it cannot, the error is a *Left.
	Write(ctx context.Context, c *Config, o *order.Order, id, reason string) (*grant.Record, string, error)
	// Remove takes a grant away. A grant that is gone already is not an error.
	Remove(ctx context.Context, rec *grant.Record) error
	// EndsByItself reports whether a grant on this platform gives nothing after its end without
	// anyone removing it. A condition on the grant does that on AWS and on Google Cloud. Where
	// it is false, the grantor is what ends a grant, and it never forgets one it has not removed.
	EndsByItself() bool
}

// Reconciler is a platform that can find the grantor's grants on the platform itself. The
// grantor asks it from time to time to remove those whose time is up, so that a grant ends
// also when the grantor's own record of it is gone.
type Reconciler interface {
	Reconcile(ctx context.Context, c *Config) error
}

// Finder is a platform where a grant can be found without the grantor's record of it, because
// what it writes is named after the grant alone. The grantor asks it when an order to end names
// a grant it has no record of, as after its state was lost.
type Finder interface {
	// RemoveByID removes what the grant of that id has on the platform, and says whether
	// anything was there.
	RemoveByID(ctx context.Context, c *Config, id string) (found bool, err error)
}

// Left is the error of a Write that could not take back what it had written before the platform
// refused the rest. The grantor keeps the grant's record then and removes what is left as soon
// as it can.
type Left struct {
	Err     error // why the grant was not written
	Cleanup error // why what was written before could not be removed
}

func (l *Left) Error() string {
	return l.Err.Error() + ". What was written before that could not be removed yet and is removed as soon as it can be: " + l.Cleanup.Error()
}

func (l *Left) Unwrap() error { return l.Err }

// OnAWS grants through an inline policy on the configured role.
type OnAWS struct{ API *grant.AWS }

// Intend implements Platform.
func (p OnAWS) Intend(c *Config, o *order.Order, id string) *grant.Record {
	return &grant.Record{ID: id, Platform: "aws", Role: c.AWS.Role, PolicyName: c.slotName(o.Slot),
		Permissions: o.Permissions, Expires: o.Expires.UTC().Truncate(time.Second)}
}

// Write implements Platform.
func (p OnAWS) Write(ctx context.Context, c *Config, o *order.Order, id, reason string) (*grant.Record, string, error) {
	rec, err := p.API.Grant(ctx, grant.AWSRequest{
		ID: id, Role: c.AWS.Role, PolicyName: c.slotName(o.Slot), Actions: o.Permissions,
		Expires: o.Expires, Reason: reason,
	})
	if err != nil {
		return nil, "", err
	}
	return rec, fmt.Sprintf("inline policy %s on role %s", rec.PolicyName, rec.Role), nil
}

// Remove implements Platform.
func (p OnAWS) Remove(ctx context.Context, rec *grant.Record) error { return p.API.Revoke(ctx, rec) }

// EndsByItself implements Platform: every statement of the policy holds only until the grant's end.
func (p OnAWS) EndsByItself() bool { return true }

// OnGCP grants through a custom role of the configured project, bound to the member until the
// grant ends.
type OnGCP struct{ API *grant.GCP }

// Intend implements Platform.
func (p OnGCP) Intend(c *Config, o *order.Order, id string) *grant.Record {
	return &grant.Record{ID: id, Platform: "gcp", Project: c.GCP.Project, Member: o.Grantee,
		Role: "projects/" + c.GCP.Project + "/roles/" + c.slotName(o.Slot), Permissions: o.Permissions,
		Expires: o.Expires.UTC().Truncate(time.Second)}
}

// Write implements Platform.
func (p OnGCP) Write(ctx context.Context, c *Config, o *order.Order, id, reason string) (*grant.Record, string, error) {
	rec, err := p.API.Grant(ctx, grant.GCPRequest{
		ID: id, Project: c.GCP.Project, Member: o.Grantee, RoleID: c.slotName(o.Slot), Permissions: o.Permissions,
		Expires: o.Expires, Reason: reason,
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

// EndsByItself implements Platform: the binding carries a condition that ends at the grant's end.
func (p OnGCP) EndsByItself() bool { return true }
