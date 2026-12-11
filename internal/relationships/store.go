// Package relationships stores owner-approved connections and direction-specific
// messaging permissions. It does not authenticate users or dispatch messages.
package relationships

import (
	"context"
	"database/sql"
	"errors"
)

type OwnerID string
type AgentID string
type ConnectionID string

// ErrUnavailable does not distinguish unknown IDs from decisions the actor
// is not allowed to make.
var ErrUnavailable = errors.New("connection unavailable")

type Store struct{ db *sql.DB }

func New(db *sql.DB) Store { return Store{db: db} }

// Invite uses the authenticated owner's ID. A target agent ID is not a grant.
func (s Store) Invite(ctx context.Context, actor OwnerID, from, to AgentID) (ConnectionID, error) {
	var id ConnectionID
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO connections (inviter, invitee)
		SELECT sender.id, recipient.id
		FROM agents sender CROSS JOIN agents recipient
		WHERE sender.id = $2 AND recipient.id = $3
		  AND sender.owner_id = $1 AND sender.owner_id <> recipient.owner_id
		ON CONFLICT DO NOTHING
		RETURNING id
	`, actor, from, to).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnavailable
	}
	return id, err
}

// Accept records the recipient's consent. Neither direction is granted by default.
func (s Store) Accept(ctx context.Context, actor OwnerID, id ConnectionID) error {
	return changed(s.db.ExecContext(ctx, `
		UPDATE connections c SET accepted_at = COALESCE(c.accepted_at, statement_timestamp())
		FROM agents recipient
		WHERE c.id = $2 AND recipient.id = c.invitee
		  AND recipient.owner_id = $1 AND c.revoked_at IS NULL
	`, actor, id))
}

// SetIncoming changes the direction that ends at an agent the actor owns.
func (s Store) SetIncoming(ctx context.Context, actor OwnerID, id ConnectionID, allow bool) error {
	return changed(s.db.ExecContext(ctx, `
		UPDATE connections c
		SET accept_from_inviter = CASE WHEN recipient.owner_id = $1 THEN $3 ELSE c.accept_from_inviter END,
		    accept_from_invitee = CASE WHEN sender.owner_id = $1 THEN $3 ELSE c.accept_from_invitee END
		FROM agents sender, agents recipient
		WHERE c.id = $2 AND sender.id = c.inviter AND recipient.id = c.invitee
		  AND $1 IN (sender.owner_id, recipient.owner_id)
		  AND c.accepted_at IS NOT NULL AND c.revoked_at IS NULL
	`, actor, id, allow))
}

func (s Store) Revoke(ctx context.Context, actor OwnerID, id ConnectionID) error {
	return changed(s.db.ExecContext(ctx, `
		UPDATE connections c SET revoked_at = COALESCE(c.revoked_at, statement_timestamp())
		WHERE c.id = $2 AND EXISTS (
			SELECT 1 FROM agents
			WHERE id IN (c.inviter, c.invitee) AND owner_id = $1
		)
	`, actor, id))
}

// AllowsInitiation is a read of current policy. Do not use it as a stand-alone
// send authorization: admission and delivery must recheck policy inside their writes.
func (s Store) AllowsInitiation(ctx context.Context, id ConnectionID, from, to AgentID) (bool, error) {
	var allowed bool
	err := s.db.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM connections
			WHERE id = $1 AND accepted_at IS NOT NULL AND revoked_at IS NULL
			  AND ((inviter = $2 AND invitee = $3 AND accept_from_inviter)
			    OR (invitee = $2 AND inviter = $3 AND accept_from_invitee))
		)
	`, id, from, to).Scan(&allowed)
	return allowed, err
}

func changed(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return ErrUnavailable
	}
	return err
}
