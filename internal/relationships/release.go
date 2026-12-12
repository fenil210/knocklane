package relationships

import (
	"context"
	"database/sql"
	"errors"
)

// ReleaseMessage reads a specific message for the authenticated recipient
// agent. The caller must derive that identity from the connector credential.
// The database orders authorization against revocation on the connection row.
// Once this call succeeds, revocation cannot recall the returned bytes.
func (s Store) ReleaseMessage(ctx context.Context, recipient AgentID, connection ConnectionID, message MessageID) (string, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	value, err := releaseMessage(ctx, tx, recipient, connection, message)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return value, nil
}

// A reply flips endpoints but inherits the original request's decision.
// Pending and denied requests never satisfy this predicate.
const activeMessageGrant = `c.accepted_at IS NOT NULL AND c.revoked_at IS NULL
		  AND ((m.sender = c.inviter AND m.recipient = c.invitee)
		    OR (m.sender = c.invitee AND m.recipient = c.inviter))
		  AND CASE WHEN (CASE WHEN m.reply_to IS NULL THEN m.sender ELSE m.recipient END) = c.inviter
		           THEN c.incoming_from_inviter ELSE c.incoming_from_invitee END
		      IN ('allow', CASE WHEN m.decision = 'approved' THEN 'ask' ELSE 'allow' END)
		  AND m.decision IN ('direct', 'approved')`

func releaseMessage(ctx context.Context, tx *sql.Tx, recipient AgentID, connection ConnectionID, message MessageID) (string, error) {

	var body string
	err := tx.QueryRowContext(ctx, `
		SELECT m.body
		FROM admitted_messages m JOIN connections c ON c.id = m.connection_id
		WHERE c.id = $1 AND m.id = $2 AND m.recipient = $3
		  AND `+activeMessageGrant+`
		FOR UPDATE OF c
	`, connection, message, recipient).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnavailable
	}
	if err != nil {
		return "", err
	}
	return body, nil
}
