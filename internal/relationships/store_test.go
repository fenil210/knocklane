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
		must(t, db.QueryRowContext(ctx, "INSERT INTO agents (owner_id) VALUES ($1) RETURNING id", owner).Scan(&agent))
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
	deny(store.SetIncoming(ctx, bob, id, true))
	check(id, a, b, false)

	must(t, other.Accept(ctx, bob, id))
	must(t, store.Accept(ctx, bob, id))
	check(id, a, b, false)
	deny(store.SetIncoming(ctx, claire, id, true))
	must(t, store.SetIncoming(ctx, bob, id, true))
	check(id, a, b, true)
	check(id, b, a, false)
	check(id, a, c, false)

	unrelated, err := store.Invite(ctx, alice, a, c)
	must(t, err)
	must(t, store.Accept(ctx, claire, unrelated))
	must(t, store.SetIncoming(ctx, claire, unrelated, true))

	deny(other.Revoke(ctx, claire, id))
	must(t, other.Revoke(ctx, alice, id))
	must(t, store.Revoke(ctx, bob, id))
	check(id, a, b, false)
	check(unrelated, a, c, true)
	deny(other.Accept(ctx, bob, id))
	deny(other.SetIncoming(ctx, bob, id, true))

	renewed, err := store.Invite(ctx, alice, a, b)
	must(t, err)
	if renewed == id {
		t.Fatal("reconnect reused the revoked connection ID")
	}
	must(t, other.Accept(ctx, bob, renewed))
	check(renewed, a, b, false)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
