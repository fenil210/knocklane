package relationships

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

//go:embed schema.sql
var schema string

func TestOwnerControls(t *testing.T) {
	dsn := os.Getenv("KNOCKLANE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set KNOCKLANE_TEST_DATABASE_URL to an isolated PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	admin, err := sql.Open("pgx", dsn)
	must(t, err)
	defer admin.Close()
	name := "test_" + strings.ToLower(rand.Text())
	_, err = admin.ExecContext(ctx, "CREATE SCHEMA "+name)
	must(t, err)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, "DROP SCHEMA "+name+" CASCADE"); err != nil {
			t.Errorf("clean test schema: %v", err)
		}
	}()

	config, err := pgx.ParseConfig(dsn)
	must(t, err)
	config.RuntimeParams["search_path"] = name
	db := stdlib.OpenDB(*config)
	defer db.Close()
	_, err = db.ExecContext(ctx, schema)
	must(t, err)
	reopened := stdlib.OpenDB(*config)
	defer reopened.Close()
	store, other := New(db), New(reopened)

	newAgent := func(subject string) (OwnerID, AgentID) {
		var owner OwnerID
		var agent AgentID
		must(t, db.QueryRowContext(ctx, "INSERT INTO owners (issuer, subject) VALUES ($1,$2) RETURNING id",
			"https://test.invalid", subject).Scan(&owner))
		must(t, db.QueryRowContext(ctx, "INSERT INTO agents (owner_id,label) VALUES ($1,$2) RETURNING id", owner, subject).Scan(&agent))
		return owner, agent
	}
	alice, a := newAgent("alice")
	bob, b := newAgent("bob")
	claire, c := newAgent("claire")

	check := func(id ConnectionID, from, to AgentID, want bool) {
		t.Helper()
		got, err := other.AllowsInitiation(ctx, id, from, to)
		must(t, err)
		if got != want {
			t.Fatalf("allows initiation %s -> %s through %s: got %t, want %t", from, to, id, got, want)
		}
	}
	deny := func(err error) {
		t.Helper()
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("unauthorized change: got %v, want ErrUnavailable", err)
		}
	}

	_, err = store.Invite(ctx, claire, a, b)
	deny(err)
	id, err := store.Invite(ctx, alice, a, b)
	must(t, err)
	_, err = other.Invite(ctx, bob, b, a)
	deny(err)
	deny(store.Accept(ctx, alice, id))
	deny(store.SetIncoming(ctx, bob, id, IncomingAllow))
	check(id, a, b, false)

	must(t, other.Accept(ctx, bob, id))
	must(t, store.Accept(ctx, bob, id))
	check(id, a, b, false)
	deny(store.SetIncoming(ctx, claire, id, IncomingAllow))
	must(t, store.SetIncoming(ctx, bob, id, IncomingAllow))
	check(id, a, b, true)
	check(id, b, a, false)
	check(id, a, c, false)

	unrelated, err := store.Invite(ctx, alice, a, c)
	must(t, err)
	must(t, store.Accept(ctx, claire, unrelated))
	must(t, store.SetIncoming(ctx, claire, unrelated, IncomingAllow))

	const request = "f2512de5-01a6-43a6-b813-f919737454aa"
	_, err = store.AdmitMessage(ctx, b, id, a, request, "reverse")
	deny(err)
	_, err = store.AdmitMessage(ctx, c, id, b, request, "not a participant")
	deny(err)
	message, err := store.AdmitMessage(ctx, a, id, b, request, "hello")
	must(t, err)
	repeated, err := other.AdmitMessage(ctx, a, id, b, request, "hello")
	must(t, err)
	if repeated != message {
		t.Fatal("retry produced a different receipt")
	}
	_, err = other.AdmitMessage(ctx, a, id, b, request, "changed")
	if !errors.Is(err, ErrRequestConflict) {
		t.Fatalf("changed retry: %v", err)
	}

	checkRelease := func(recipient AgentID, connection ConnectionID, message MessageID, want string) {
		t.Helper()
		body, err := other.ReleaseMessage(ctx, recipient, connection, message)
		if want == "" {
			deny(err)
		} else {
			must(t, err)
		}
		if body != want {
			t.Fatalf("release: got %q, want %q", body, want)
		}
	}
	checkRelease(a, id, message, "")
	checkRelease(c, id, message, "")
	checkRelease(b, unrelated, message, "")
	checkRelease(b, id, message, "hello")

	deny(other.Revoke(ctx, claire, id))
	must(t, other.Revoke(ctx, alice, id))
	must(t, store.Revoke(ctx, bob, id))
	check(id, a, b, false)
	check(unrelated, a, c, true)
	_, err = other.AdmitMessage(ctx, a, id, b, request, "hello")
	deny(err)
	const second = "ba30ff64-ff89-4cca-9c78-1c31281a82d0"
	_, err = other.AdmitMessage(ctx, a, id, b, second, "after revocation")
	deny(err)
	checkRelease(b, id, message, "")
	unrelatedMessage, err := other.AdmitMessage(ctx, a, unrelated, c, request, "unrelated")
	must(t, err)
	checkRelease(c, unrelated, unrelatedMessage, "unrelated")
	var count int
	must(t, reopened.QueryRowContext(ctx, "SELECT count(*) FROM admitted_messages").Scan(&count))
	if count != 2 {
		t.Fatalf("want only the two authorized writes, got %d", count)
	}

	deny(other.Accept(ctx, bob, id))
	deny(other.SetIncoming(ctx, bob, id, IncomingAllow))

	renewed, err := store.Invite(ctx, alice, a, b)
	must(t, err)
	if renewed == id {
		t.Fatal("reconnect reused the revoked connection ID")
	}
	must(t, other.Accept(ctx, bob, renewed))
	check(renewed, a, b, false)
	must(t, store.SetIncoming(ctx, bob, renewed, IncomingAllow))
	checkRelease(b, renewed, message, "")

	_, _, err = other.IssueConnector(ctx, claire, a)
	deny(err)
	aliceCredential, aliceToken, err := store.IssueConnector(ctx, alice, a)
	must(t, err)
	bobCredential, bobToken, err := other.IssueConnector(ctx, bob, b)
	must(t, err)
	secondBobCredential, secondBobToken, err := other.IssueConnector(ctx, bob, b)
	must(t, err)
	deny(other.RevokeConnector(ctx, bob, aliceCredential))
	viaConnector, err := store.AdmitFromConnector(ctx, aliceToken, renewed, b, second, "by credential")
	must(t, err)
	_, err = store.AdmitFromConnector(ctx, bobToken, renewed, b, second, "wrong sender")
	deny(err)
	_, err = store.ReleaseToConnector(ctx, aliceToken, renewed, viaConnector)
	deny(err)
	body, err := other.ReleaseToConnector(ctx, bobToken, renewed, viaConnector)
	must(t, err)
	if body != "by credential" {
		t.Fatalf("recipient credential returned %q", body)
	}
	must(t, store.RevokeConnector(ctx, bob, bobCredential))
	_, err = other.ReleaseToConnector(ctx, bobToken, renewed, viaConnector)
	if !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("revoked credential: got %v", err)
	}
	body, err = other.ReleaseToConnector(ctx, secondBobToken, renewed, viaConnector)
	must(t, err)
	if body != "by credential" {
		t.Fatalf("independent credential returned %q", body)
	}
	must(t, changed(db.ExecContext(ctx, "UPDATE connector_credentials SET expires_at = now() WHERE id = $1", secondBobCredential)))
	_, err = other.ReleaseToConnector(ctx, secondBobToken, renewed, viaConnector)
	if !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("expired credential: got %v", err)
	}

	queued, err := store.AdmitMessage(ctx, a, renewed, b, request, "unreleased")
	must(t, err)
	tx, err := db.BeginTx(ctx, nil)
	must(t, err)
	defer tx.Rollback()
	var revokerPID int
	must(t, tx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&revokerPID))
	// Hold a revocation uncommitted until PostgreSQL confirms the reader is
	// waiting. This exercises rechecking after a competing write, not sleeps.
	must(t, changed(tx.ExecContext(ctx, "UPDATE connections SET revoked_at = now() WHERE id = $1", renewed)))
	type releaseResult struct {
		body string
		err  error
	}
	result := make(chan releaseResult, 1)
	go func() {
		body, err := other.ReleaseMessage(ctx, b, renewed, queued)
		result <- releaseResult{body, err}
	}()
	waitCtx, stopWaiting := context.WithTimeout(ctx, 5*time.Second)
	defer stopWaiting()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var waiting bool
		must(t, admin.QueryRowContext(waitCtx, `
			SELECT EXISTS (
				SELECT 1 FROM pg_stat_activity
				WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid))
			)
		`, revokerPID).Scan(&waiting))
		if waiting {
			break
		}
		select {
		case got := <-result:
			t.Fatalf("release completed before revocation committed: body=%q err=%v", got.body, got.err)
		case <-waitCtx.Done():
			t.Fatal("release did not wait on connection lock")
		case <-tick.C:
		}
	}
	must(t, tx.Commit())
	select {
	case got := <-result:
		deny(got.err)
		if got.body != "" {
			t.Fatalf("revoked release returned %q", got.body)
		}
	case <-ctx.Done():
		t.Fatal("release did not finish after revocation committed")
	}
	t.Run("OIDC owner session", func(t *testing.T) {
		checkOwnerLogin(t, ctx, store)
	})

	t.Run("authenticated HTTP round trip", func(t *testing.T) {
		sender, sendAgent := newAgent("pilot-sender")
		recipient, receiveAgent := newAgent("pilot-recipient")
		outside, outsider := newAgent("pilot-outsider")
		checkPilotHTTP(t, ctx, db, store, sender, sendAgent, recipient, receiveAgent, outside, outsider)
	})
	t.Run("MCP inbox over stdio and HTTPS", func(t *testing.T) {
		sender, sendAgent := newAgent("mcp-sender")
		recipient, receiveAgent := newAgent("mcp-recipient")
		checkPilotMCP(t, ctx, store, sender, sendAgent, recipient, receiveAgent)
	})
	t.Run("MCP inbox over private HTTP", func(t *testing.T) {
		sender, sendAgent := newAgent("http-mcp-sender")
		recipient, receiveAgent := newAgent("http-mcp-recipient")
		checkPrivateMCP(t, ctx, store, sender, sendAgent, recipient, receiveAgent)
	})
	t.Run("one-use MCP consent exchange", func(t *testing.T) {
		sender, sendAgent := newAgent("consent-sender")
		recipient, receiveAgent := newAgent("consent-recipient")
		checkMCPConsent(t, ctx, store, sender, sendAgent, recipient, receiveAgent)
	})
	t.Run("receive approval for one request", func(t *testing.T) {
		aOwner, a := newAgent("approval-sender")
		bOwner, b := newAgent("approval-recipient")
		cOwner, c := newAgent("approval-control")
		checkRequestApproval(t, ctx, store, other, aOwner, a, bOwner, b, cOwner, c)
	})
	t.Run("pilot expiry maintenance", func(t *testing.T) {
		sender, from := newAgent("expiry-sender")
		_, to := newAgent("expiry-recipient")
		checkPilotExpiry(t, ctx, store, sender, from, to)
	})
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
