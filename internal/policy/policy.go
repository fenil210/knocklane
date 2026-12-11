// Package policy evaluates typed requests using a current authorization snapshot.
// It does not authenticate a peer, store permissions, or execute an action.
package policy

import "time"

type Operation string

const (
	ReadAvailability Operation = "availability.read"
	CreateBooking    Operation = "booking.create"
)

type Decision string

const (
	Deny            Decision = "deny"
	RequireApproval Decision = "require_approval"
	Allow           Decision = "allow"
)

type Window struct {
	Start time.Time
	End   time.Time
}

func (w Window) valid() bool {
	return !w.Start.IsZero() && w.End.After(w.Start)
}

func (w Window) contains(other Window) bool {
	return w.valid() && !other.Start.Before(w.Start) && !other.End.After(w.End)
}

type Request struct {
	ID        string
	Peer      string // Populated from authenticated identity, never from a peer payload.
	Operation Operation
	Resource  string
	Window    Window
}

type Contact struct {
	Peer       string
	Generation uint64 // Changes on revocation and never resets on reconnection.
	ExpiresAt  time.Time
	Revoked    bool
}

// Grant only confers availability access. It cannot authorize booking.
type Grant struct {
	Peer       string
	Generation uint64
	Resource   string
	Window     Window
	ExpiresAt  time.Time
}

// Approval is owner-issued, bound to one immutable request and consumed by
// the caller in the transaction that records the authorized operation.
type Approval struct {
	Request    Request
	Generation uint64
	ExpiresAt  time.Time
	Consumed   bool
}

// Evaluate takes at most one contact, grant, and approval; storage selects
// records by key. A permitted result is not a credential or a durable lease.
// The caller must serialize revocation with authorization and effect admission.
func Evaluate(now time.Time, req Request, contact Contact, grant *Grant, approval *Approval) Decision {
	if now.IsZero() || req.ID == "" || req.Peer == "" || req.Resource == "" || !req.Window.valid() {
		return Deny
	}
	if req.Peer != contact.Peer || contact.Generation == 0 || contact.Revoked || !now.Before(contact.ExpiresAt) {
		return Deny
	}

	switch req.Operation {
	case ReadAvailability:
		if grant != nil && req.Peer == grant.Peer && contact.Generation == grant.Generation &&
			req.Resource == grant.Resource && now.Before(grant.ExpiresAt) &&
			grant.Window.contains(req.Window) {
			return Allow
		}
		return Deny
	case CreateBooking:
		if approval == nil {
			return RequireApproval
		}
		if approval.Consumed || approval.Generation != contact.Generation ||
			!now.Before(approval.ExpiresAt) || !sameRequest(req, approval.Request) {
			return Deny
		}
		return Allow
	default:
		return Deny
	}
}

func sameRequest(a, b Request) bool {
	return a.ID == b.ID && a.Peer == b.Peer && a.Operation == b.Operation &&
		a.Resource == b.Resource && a.Window.Start.Equal(b.Window.Start) && a.Window.End.Equal(b.Window.End)
}
