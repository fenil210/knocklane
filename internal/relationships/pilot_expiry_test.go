package relationships

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func checkPilotExpiry(t *testing.T, ctx context.Context, store Store, sender OwnerID, from, to AgentID) {
	t.Helper()
	sqlScript, err := os.ReadFile("../../scripts/install-pilot-expiry.sql")
	must(t, err)
	var schemaName string
	must(t, store.db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&schemaName))
	schema := pgx.Identifier{schemaName}.Sanitize()
	// Use the isolated test schema rather than the hosted pilot schema.
	_, err = store.db.ExecContext(ctx, strings.ReplaceAll(string(sqlScript), "pilot.", schema+"."))
	must(t, err)
	const lockedInvite = "locked-cleanup-test@gmail.com"
	_, err = store.db.ExecContext(ctx, "INSERT INTO browser_pilot_invites VALUES ($1, now()-interval '1 day')", lockedInvite)
	must(t, err)
	lock, err := store.db.BeginTx(ctx, nil)
	must(t, err)
	defer lock.Rollback()
	var locked string
	must(t, lock.QueryRowContext(ctx, "SELECT email FROM browser_pilot_invites WHERE email=$1 FOR UPDATE", lockedInvite).Scan(&locked))

	tx, err := store.db.BeginTx(ctx, nil)
	must(t, err)
	defer tx.Rollback()
	role := pgx.Identifier{schemaName + "_cleanup"}.Sanitize()
	_, err = tx.ExecContext(ctx, "CREATE ROLE "+role+" NOLOGIN; GRANT USAGE ON SCHEMA "+schema+" TO "+role)
	must(t, err)
	call := "SELECT " + schema + ".expire_pilot_data()"
	deny := func(query string) {
		t.Helper()
		_, err := tx.ExecContext(ctx, "SAVEPOINT denied_action")
		must(t, err)
		_, err = tx.ExecContext(ctx, query)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("expected permission denial for %s: %v", query, err)
		}
		_, err = tx.ExecContext(ctx, "ROLLBACK TO SAVEPOINT denied_action; RELEASE SAVEPOINT denied_action")
		must(t, err)
	}
	_, err = tx.ExecContext(ctx, "SET LOCAL ROLE "+role)
	must(t, err)
	deny(call)
	_, err = tx.ExecContext(ctx, "RESET ROLE; GRANT EXECUTE ON FUNCTION "+schema+".expire_pilot_data() TO "+role)
	must(t, err)
	sweep := func() {
		t.Helper()
		_, err := tx.ExecContext(ctx, "SET LOCAL ROLE "+role+"; SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s'")
		must(t, err)
		_, err = tx.ExecContext(ctx, call)
		must(t, err)
		_, err = tx.ExecContext(ctx, "RESET ROLE")
		must(t, err)
	}

	_, err = tx.ExecContext(ctx, `
	 INSERT INTO owner_sessions(digest,owner_id,expires_at,verified_email)
	 SELECT decode(repeat(n,32),'hex'),$1,now()+ttl,'cleanup-test@gmail.com'
	 FROM (VALUES ('01',interval '-1 day'),('02',interval '1 day')) AS session(n,ttl)`, sender)
	must(t, err)
	_, err = tx.ExecContext(ctx, `
	 INSERT INTO browser_pairing_invites(from_agent,from_email,to_email,expires_at)
	 SELECT $1,'cleanup-test@gmail.com','cleanup-' || n || '@gmail.com',
	        CASE WHEN n=270 THEN now()+interval '1 day' ELSE now()-interval '1 day' END
	 FROM generate_series(1,270) n`, from)
	must(t, err)
	var connection ConnectionID
	must(t, tx.QueryRowContext(ctx, `
	 INSERT INTO connections(inviter,invitee,accepted_at,incoming_from_inviter)
	 VALUES($1,$2,now(),'allow') RETURNING id`, from, to).Scan(&connection))
	message, err := admitMessage(ctx, tx, from, connection, to, "a09b42aa-959a-4851-94d0-ec9a10078150", "Admitted message")
	must(t, err)
	_, err = tx.ExecContext(ctx, "SET LOCAL ROLE "+role)
	must(t, err)
	deny("SELECT body FROM " + schema + ".admitted_messages")
	deny("DELETE FROM " + schema + ".browser_pilot_invites")
	_, err = tx.ExecContext(ctx, "RESET ROLE")
	must(t, err)
	for _, want := range []int{14, 1, 1} {
		sweep()
		var remaining int
		var activeSession, expiredSession, freshOffer bool
		must(t, tx.QueryRowContext(ctx, `
		 SELECT (SELECT count(*) FROM browser_pairing_invites WHERE from_agent=$1),
		        EXISTS(SELECT 1 FROM owner_sessions WHERE digest=decode(repeat('02',32),'hex')),
		        EXISTS(SELECT 1 FROM owner_sessions WHERE digest=decode(repeat('01',32),'hex')),
		        EXISTS(SELECT 1 FROM browser_pairing_invites WHERE from_agent=$1 AND to_email='cleanup-270@gmail.com')`,
			from).Scan(&remaining, &activeSession, &expiredSession, &freshOffer))
		if remaining != want || !activeSession || expiredSession || !freshOffer {
			t.Fatalf("unexpected sweep result: remaining invites %d (want %d), session active=%t expired=%t, fresh offer=%t",
				remaining, want, activeSession, expiredSession, freshOffer)
		}
	}
	var exists bool
	must(t, tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM browser_pilot_invites WHERE email=$1)", lockedInvite).Scan(&exists))
	if !exists {
		t.Fatal("cleanup removed a locked invite")
	}
	must(t, lock.Rollback())
	sweep()
	must(t, tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM browser_pilot_invites WHERE email=$1)", lockedInvite).Scan(&exists))
	if exists {
		t.Fatal("cleanup did not collect the unlocked expired invite")
	}
	body, err := releaseMessage(ctx, tx, to, connection, message)
	must(t, err)
	if body != "Admitted message" {
		t.Fatal("maintenance removed an admitted message")
	}
}
