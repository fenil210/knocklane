package relationships

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"unicode/utf8"
)

type MessageID string

var (
	ErrInvalidMessage  = errors.New("invalid message")
	ErrRequestConflict = errors.New("request key already used for different content")
)

// AdmitMessage takes the sender identity from an authenticated connector, not
// the request body. It writes and authorizes under the same per-connection
// lock used by grant updates and revocation. A receipt does not imply delivery.
func (s Store) AdmitMessage(ctx context.Context, sender AgentID, connection ConnectionID, recipient AgentID, requestKey, body string) (MessageID, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	value, err := admitMessage(ctx, tx, sender, connection, recipient, requestKey, body)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return value, nil
}

func admitMessage(ctx context.Context, tx *sql.Tx, sender AgentID, connection ConnectionID, recipient AgentID, requestKey, body string) (MessageID, error) {
	if len(body) == 0 || len(body) > 16384 || !utf8.ValidString(body) || strings.IndexByte(body, 0) >= 0 {
		return "", ErrInvalidMessage
	}

	var allowed bool
	err := tx.QueryRowContext(ctx, `
		SELECT CASE WHEN inviter = $2 THEN accept_from_inviter ELSE accept_from_invitee END
		FROM connections
		WHERE id = $1 AND accepted_at IS NOT NULL AND revoked_at IS NULL
		  AND ((inviter = $2 AND invitee = $3) OR (invitee = $2 AND inviter = $3))
		FOR UPDATE
	`, connection, sender, recipient).Scan(&allowed)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !allowed) {
		return "", ErrUnavailable
	}
	if err != nil {
		return "", err
	}

	var id MessageID
	err = tx.QueryRowContext(ctx, `
		INSERT INTO admitted_messages (connection_id, sender, recipient, request_key, body)
		VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (connection_id, sender, request_key) DO NOTHING
		RETURNING id
	`, connection, sender, recipient, requestKey, body).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		var existing string
		err = tx.QueryRowContext(ctx, `
			SELECT id, body FROM admitted_messages
			WHERE connection_id = $1 AND sender = $2 AND request_key = $3
		`, connection, sender, requestKey).Scan(&id, &existing)
		if err == nil && existing != body {
			return "", ErrRequestConflict
		}
	}
	if err != nil {
		return "", err
	}
	return id, nil
}
