package relationships

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
)

type CredentialID string

var ErrInvalidCredential = errors.New("invalid connector credential")

// IssueConnector issues a one-day agent credential to its authenticated owner.
// Only the digest is persisted; return the secret once over a trusted channel.
func (s Store) IssueConnector(ctx context.Context, actor OwnerID, agent AgentID) (CredentialID, string, error) {
	var random [32]byte
	rand.Read(random[:])
	digest := sha256.Sum256(random[:])
	var id CredentialID
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO connector_credentials (agent_id, digest, expires_at)
		SELECT id, $3, statement_timestamp() + interval '24 hours'
		FROM agents WHERE owner_id = $1 AND id = $2
		RETURNING id
	`, actor, agent, digest[:]).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrUnavailable
	}
	if err != nil {
		return "", "", err
	}
	return id, base64.RawURLEncoding.EncodeToString(random[:]), nil
}

// RevokeConnector does not revoke the agent's connections or other credentials.
func (s Store) RevokeConnector(ctx context.Context, actor OwnerID, id CredentialID) error {
	return changed(s.db.ExecContext(ctx, `
		UPDATE connector_credentials c
		SET revoked_at = COALESCE(c.revoked_at, statement_timestamp())
		FROM agents a
		WHERE c.id = $2 AND a.id = c.agent_id AND a.owner_id = $1
	`, actor, id))
}

// AdmitFromConnector derives the sender solely from the presented credential.
func (s Store) AdmitFromConnector(ctx context.Context, token string, connection ConnectionID, recipient AgentID, key, body string) (MessageID, error) {
	return asConnector(ctx, s, token, func(tx *sql.Tx, sender AgentID) (MessageID, error) {
		return admitMessage(ctx, tx, sender, connection, recipient, key, body)
	})
}

func (s Store) replyFromConnector(ctx context.Context, token string, connection ConnectionID, parent MessageID, key, body string) (MessageID, error) {
	return asConnector(ctx, s, token, func(tx *sql.Tx, sender AgentID) (MessageID, error) {
		return admitReply(ctx, tx, sender, connection, parent, key, body)
	})
}

// ReleaseToConnector derives the recipient solely from the presented credential.
func (s Store) ReleaseToConnector(ctx context.Context, token string, connection ConnectionID, message MessageID) (string, error) {
	return asConnector(ctx, s, token, func(tx *sql.Tx, recipient AgentID) (string, error) {
		return releaseMessage(ctx, tx, recipient, connection, message)
	})
}

// Operations lock the credential first, then the connection if needed. Credential
// revocation takes the same row lock, so a successful revocation cannot race
// ahead of an operation already authorized with that credential.
func asConnector[T any](ctx context.Context, s Store, token string, operation func(*sql.Tx, AgentID) (T, error)) (T, error) {
	var zero T
	encoding := base64.RawURLEncoding.Strict()
	if len(token) != encoding.EncodedLen(32) {
		return zero, ErrInvalidCredential
	}
	raw, err := encoding.DecodeString(token)
	if err != nil || len(raw) != 32 {
		return zero, ErrInvalidCredential
	}
	digest := sha256.Sum256(raw)
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	var agent AgentID
	err = tx.QueryRowContext(ctx, `
		SELECT agent_id FROM connector_credentials
		WHERE digest = $1 AND revoked_at IS NULL AND expires_at > statement_timestamp()
		FOR SHARE
	`, digest[:]).Scan(&agent)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, ErrInvalidCredential
	}
	if err != nil {
		return zero, err
	}
	value, err := operation(tx, agent)
	if err != nil {
		return zero, err
	}
	if err := tx.Commit(); err != nil {
		return zero, err
	}
	return value, nil
}
