package relationships

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"unicode/utf8"
)

type MessageID string

type messageDecision string

const (
	directMessage   messageDecision = "direct"
	pendingMessage  messageDecision = "pending"
	approvedMessage messageDecision = "approved"
	deniedMessage   messageDecision = "denied"
)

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
	if !validMessageBody(body) {
		return "", ErrInvalidMessage
	}

	var mode IncomingMode
	err := tx.QueryRowContext(ctx, `
		SELECT CASE WHEN inviter = $2 THEN incoming_from_inviter ELSE incoming_from_invitee END
		FROM connections
		WHERE id = $1 AND accepted_at IS NOT NULL AND revoked_at IS NULL
		  AND ((inviter = $2 AND invitee = $3) OR (invitee = $2 AND inviter = $3))
		FOR UPDATE
	`, connection, sender, recipient).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnavailable
	}
	if err != nil {
		return "", err
	}

	switch mode {
	case IncomingAllow:
		return insertMessage(ctx, tx, sender, connection, recipient, requestKey, body, "", directMessage)
	case IncomingAsk:
		return insertMessage(ctx, tx, sender, connection, recipient, requestKey, body, "", pendingMessage)
	default:
		return "", ErrUnavailable
	}
}

// The parent's recipient is the only agent that can reply. The destination
// is always the parent's sender and cannot be chosen by the connector.
func admitReply(ctx context.Context, tx *sql.Tx, sender AgentID, connection ConnectionID, parent MessageID, requestKey, body string) (MessageID, error) {
	if !validMessageBody(body) {
		return "", ErrInvalidMessage
	}
	recipient, decision, err := lockReplyParent(ctx, tx, sender, connection, parent)
	if err != nil {
		return "", err
	}
	return insertMessage(ctx, tx, sender, connection, recipient, requestKey, body, parent, decision)
}

func lockReplyParent(ctx context.Context, tx *sql.Tx, sender AgentID, connection ConnectionID, parent MessageID) (AgentID, messageDecision, error) {
	var recipient AgentID
	var decision messageDecision
	err := tx.QueryRowContext(ctx, `
		SELECT m.sender, m.decision
		FROM admitted_messages m JOIN connections c ON c.id = m.connection_id
		WHERE c.id = $1 AND m.id = $2 AND m.recipient = $3 AND m.reply_to IS NULL
		  AND `+activeMessageGrant+`
		FOR UPDATE OF c
	`, connection, parent, sender).Scan(&recipient, &decision)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrUnavailable
	}
	return recipient, decision, err
}

func validMessageBody(body string) bool {
	return len(body) > 0 && len(body) <= 16384 && utf8.ValidString(body) && strings.IndexByte(body, 0) < 0
}

func insertMessage(ctx context.Context, tx *sql.Tx, sender AgentID, connection ConnectionID, recipient AgentID, requestKey, body string, parent MessageID, decision messageDecision) (MessageID, error) {
	var id MessageID
	err := tx.QueryRowContext(ctx, `
		INSERT INTO admitted_messages (connection_id, sender, recipient, request_key, body, reply_to, decision)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6, '')::uuid, $7)
		ON CONFLICT DO NOTHING
		RETURNING id
	`, connection, sender, recipient, requestKey, body, parent, decision).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		var same bool
		err = tx.QueryRowContext(ctx, `
			SELECT id, body = $4 AND reply_to IS NOT DISTINCT FROM NULLIF($5, '')::uuid
			FROM admitted_messages
			WHERE connection_id = $1 AND sender = $2 AND request_key = $3
		`, connection, sender, requestKey, body, parent).Scan(&id, &same)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !same) {
			return "", ErrRequestConflict
		}
	}
	if err != nil {
		return "", err
	}
	return id, nil
}
