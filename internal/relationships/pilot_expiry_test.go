package relationships

import (
	"context"
	"os"
	"testing"
)

func checkPilotExpiry(t *testing.T, ctx context.Context, store Store, sender OwnerID, from, to AgentID) {
	t.Helper()
	sqlScript, err := os.ReadFile("../../scripts/expire-pilot-data.sql")
	must(t, err)
	tx, err := store.db.BeginTx(ctx, nil)
	must(t, err)
	defer tx.Rollback()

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
	for _, want := range []int{14, 1, 1} {
		_, err = tx.ExecContext(ctx, string(sqlScript))
		must(t, err)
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
	body, err := releaseMessage(ctx, tx, to, connection, message)
	must(t, err)
	if body != "Admitted message" {
		t.Fatal("maintenance removed an admitted message")
	}
}
