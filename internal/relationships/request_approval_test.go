package relationships

import (
	"context"
	"errors"
	"testing"
	"time"
)

func checkRequestApproval(t *testing.T, ctx context.Context, s, secondStore Store, aOwner OwnerID, a AgentID, bOwner OwnerID, b AgentID, cOwner OwnerID, c AgentID) {
	t.Helper()
	denied := func(err error) {
		t.Helper()
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("got %v, want ErrUnavailable", err)
		}
	}
	link, err := s.Invite(ctx, aOwner, a, b)
	must(t, err)
	denied(s.SetIncoming(ctx, bOwner, link, IncomingAsk))
	must(t, s.Accept(ctx, bOwner, link))
	_, aToken, err := s.IssueConnector(ctx, aOwner, a)
	must(t, err)
	_, bToken, err := s.IssueConnector(ctx, bOwner, b)
	must(t, err)
	const k1 = "0dfdd063-687b-45fa-a077-5d66074c3cee"
	const k2 = "c7cfaf6d-c9d6-47be-ac86-df03decb86ea"
	const k3 = "b0ae2a75-7165-40ab-9066-f7ad82f7ec4e"
	const replyKey = "4e7560ff-508d-44b4-aa5b-e9d45dc5173c"
	send := func(key, body string) (MessageID, error) {
		return s.AdmitFromConnector(ctx, aToken, link, b, key, body)
	}
	read := func(id MessageID) (string, error) {
		return s.ReleaseToConnector(ctx, bToken, link, id)
	}
	inbox := func(want ...MessageID) {
		t.Helper()
		page, err := secondStore.connectorInbox(ctx, bToken, "")
		must(t, err)
		if len(page.Messages) != len(want) {
			t.Fatalf("inbox shows %d references, want %d", len(page.Messages), len(want))
		}
		for _, id := range want {
			found := false
			for _, ref := range page.Messages {
				found = found || ref.Message == id
			}
			if !found {
				t.Fatal("expected visible reference missing")
			}
		}
	}

	_, err = send(k1, "first")
	denied(err) // Pairing alone still leaves the direction off.
	denied(s.SetIncoming(ctx, cOwner, link, IncomingAllow))
	must(t, s.SetIncoming(ctx, bOwner, link, IncomingAsk))
	first, err := send(k1, "first")
	must(t, err)
	second, err := send(k2, "second")
	must(t, err)
	control, err := s.Invite(ctx, cOwner, c, b)
	must(t, err)
	must(t, s.Accept(ctx, bOwner, control))
	must(t, s.SetIncoming(ctx, bOwner, control, IncomingAllow))
	unrelated, err := s.AdmitMessage(ctx, c, control, b, k1, "unrelated")
	must(t, err)
	inbox(unrelated)
	_, err = read(first)
	denied(err)
	_, err = s.replyFromConnector(ctx, bToken, link, first, replyKey, "reply")
	denied(err)
	denied(s.DecideRequest(ctx, aOwner, link, first, true))
	denied(s.DecideRequest(ctx, cOwner, link, first, true))
	denied(s.DecideRequest(ctx, bOwner, control, first, true))

	must(t, secondStore.DecideRequest(ctx, bOwner, link, first, true))
	must(t, s.DecideRequest(ctx, bOwner, link, first, true))
	denied(s.DecideRequest(ctx, bOwner, link, first, false))
	again, err := send(k1, "first")
	must(t, err)
	if again != first {
		t.Fatal("retry created a different request")
	}
	_, err = send(k1, "changed")
	if !errors.Is(err, ErrRequestConflict) {
		t.Fatalf("conflicting retry: %v", err)
	}
	inbox(first, unrelated)
	body, err := read(first)
	must(t, err)
	if body != "first" {
		t.Fatal("approved request did not return the expected text")
	}
	_, err = read(second)
	denied(err)

	reply, err := s.replyFromConnector(ctx, bToken, link, first, replyKey, "reply")
	must(t, err)
	body, err = s.ReleaseToConnector(ctx, aToken, link, reply)
	must(t, err)
	if body != "reply" {
		t.Fatal("linked reply did not inherit the request's approval")
	}
	_, err = s.AdmitFromConnector(ctx, bToken, link, a, k1, "reverse request")
	denied(err)
	must(t, s.DecideRequest(ctx, bOwner, link, second, false))
	denied(s.DecideRequest(ctx, bOwner, link, second, true))
	denied(s.DecideRequest(ctx, aOwner, link, reply, true))

	third, err := send(k3, "third")
	must(t, err)
	// Changing policy must not automatically release an existing pending or denied row.
	must(t, s.SetIncoming(ctx, bOwner, link, IncomingAllow))
	_, err = read(third)
	denied(err)
	_, err = read(second)
	denied(err)
	must(t, s.SetIncoming(ctx, bOwner, link, IncomingAsk))
	// Confirm that a decision started while revocation is uncommitted waits
	// on that connection and then sees the committed revocation.
	revoke, err := s.db.BeginTx(ctx, nil)
	must(t, err)
	defer revoke.Rollback()
	var revoker int
	must(t, revoke.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&revoker))
	must(t, changed(revoke.ExecContext(ctx, "UPDATE connections SET revoked_at = now() WHERE id = $1", link)))
	raceCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- secondStore.DecideRequest(raceCtx, bOwner, link, third, true) }()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var blocked bool
		must(t, s.db.QueryRowContext(raceCtx, `
			SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			               WHERE $1 = ANY(pg_blocking_pids(pid)))
		`, revoker).Scan(&blocked))
		if blocked {
			break
		}
		select {
		case err := <-result:
			t.Fatalf("decision finished before revocation committed: %v", err)
		case <-raceCtx.Done():
			t.Fatal("decision did not wait on the connection lock")
		case <-tick.C:
		}
	}
	must(t, revoke.Commit())
	select {
	case err := <-result:
		denied(err)
	case <-raceCtx.Done():
		t.Fatal("decision did not finish after revocation")
	}
	denied(secondStore.DecideRequest(ctx, bOwner, link, third, true))
	_, err = read(first)
	denied(err)
	_, err = s.ReleaseToConnector(ctx, aToken, link, reply)
	denied(err)
	_, err = send(k1, "first")
	denied(err)
	inbox(unrelated)
}
