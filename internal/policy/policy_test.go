package policy

import (
	"testing"
	"time"
)

func TestPermissionBoundary(t *testing.T) {
	now := time.Date(2027, 1, 12, 10, 0, 0, 0, time.UTC)
	w := Window{Start: now.Add(time.Hour), End: now.Add(2 * time.Hour)}
	read := Request{ID: "r1", Peer: "alice", Operation: ReadAvailability, Resource: "office", Window: w}
	book := read
	book.ID, book.Operation = "b1", CreateBooking
	contact := Contact{Peer: "alice", Generation: 1, ExpiresAt: now.Add(time.Hour)}
	grant := Grant{Peer: "alice", Generation: 1, Resource: "office", Window: w, ExpiresAt: now.Add(time.Hour)}
	approval := Approval{Request: book, Generation: 1, ExpiresAt: now.Add(time.Minute)}
	tests := []struct {
		name     string
		req      Request
		grant    bool
		approval bool
		change   func(*Request, *Contact, *Grant, *Approval)
		want     Decision
	}{
		{name: "matching read", req: read, grant: true, want: Allow},
		{name: "contact alone is not data access", req: read, want: Deny},
		{name: "booking cannot inherit read grant", req: book, grant: true, want: RequireApproval},
		{name: "exact owner-approved booking", req: book, approval: true, want: Allow},
		{name: "unknown operation denied", req: read, grant: true, change: func(r *Request, _ *Contact, _ *Grant, _ *Approval) { r.Operation = "calendar.raw" }, want: Deny},
		{name: "wrong peer", req: read, grant: true, change: func(r *Request, _ *Contact, _ *Grant, _ *Approval) { r.Peer = "bob" }, want: Deny},
		{name: "wrong resource", req: read, grant: true, change: func(r *Request, _ *Contact, _ *Grant, _ *Approval) { r.Resource = "personal" }, want: Deny},
		{name: "window exceeds grant", req: read, grant: true, change: func(r *Request, _ *Contact, _ *Grant, _ *Approval) { r.Window.End = r.Window.End.Add(time.Second) }, want: Deny},
		{name: "invalid window", req: read, grant: true, change: func(r *Request, _ *Contact, _ *Grant, _ *Approval) { r.Window.Start = r.Window.End }, want: Deny},
		{name: "grant expiry is exclusive", req: read, grant: true, change: func(_ *Request, _ *Contact, g *Grant, _ *Approval) { g.ExpiresAt = now }, want: Deny},
		{name: "contact expiry is exclusive", req: read, grant: true, change: func(_ *Request, c *Contact, _ *Grant, _ *Approval) { c.ExpiresAt = now }, want: Deny},
		{name: "revoked contact cannot book", req: book, approval: true, change: func(_ *Request, c *Contact, _ *Grant, _ *Approval) { c.Revoked = true }, want: Deny},
		{name: "reconnection must not revive stale grants", req: read, grant: true, change: func(_ *Request, c *Contact, _ *Grant, _ *Approval) { c.Generation++ }, want: Deny},
		{name: "reconnection must not revive old approvals", req: book, approval: true, change: func(_ *Request, c *Contact, _ *Grant, _ *Approval) { c.Generation++ }, want: Deny},
		{name: "approval not transferable to another slot", req: book, approval: true, change: func(r *Request, _ *Contact, _ *Grant, _ *Approval) { r.Window.End = r.Window.End.Add(time.Minute) }, want: Deny},
		{name: "approval not transferable to another operation id", req: book, approval: true, change: func(r *Request, _ *Contact, _ *Grant, _ *Approval) { r.ID = "b2" }, want: Deny},
		{name: "consumed approval cannot authorize again", req: book, approval: true, change: func(_ *Request, _ *Contact, _ *Grant, a *Approval) { a.Consumed = true }, want: Deny},
		{name: "approval expiry is exclusive", req: book, approval: true, change: func(_ *Request, _ *Contact, _ *Grant, a *Approval) { a.ExpiresAt = now }, want: Deny},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, c, g, a := tt.req, contact, grant, approval
			if tt.change != nil {
				tt.change(&r, &c, &g, &a)
			}
			var gp *Grant
			var ap *Approval
			if tt.grant {
				gp = &g
			}
			if tt.approval {
				ap = &a
			}
			if got := Evaluate(now, r, c, gp, ap); got != tt.want {
				t.Fatalf("Evaluate = %q, want %q", got, tt.want)
			}
		})
	}
}

func BenchmarkEvaluateAvailability(b *testing.B) {
	now := time.Date(2027, 1, 12, 10, 0, 0, 0, time.UTC)
	window := Window{Start: now.Add(time.Hour), End: now.Add(2 * time.Hour)}
	req := Request{ID: "r1", Peer: "alice", Operation: ReadAvailability, Resource: "office", Window: window}
	contact := Contact{Peer: req.Peer, Generation: 1, ExpiresAt: now.Add(time.Hour)}
	grant := Grant{Peer: req.Peer, Generation: 1, Resource: req.Resource, Window: window, ExpiresAt: now.Add(time.Hour)}
	b.ReportAllocs()
	for b.Loop() {
		if got := Evaluate(now, req, contact, &grant, nil); got != Allow {
			b.Fatal(got)
		}
	}
}
