package relationships

import (
	"context"
	"database/sql"
	"errors"
)

type mcpGrantID string

// grantMCPRead persists one receiving agent's consent for one OAuth client.
// It is not an authorization endpoint. The eventual code exchange must
// validate the client and consume one-time consent before issuing a token.
func (s Store) grantMCPRead(ctx context.Context, owner OwnerID, agent AgentID, client string) (mcpGrantID, error) {
	var id mcpGrantID
	err := s.db.QueryRowContext(ctx, `
		INSERT INTO mcp_read_grants (agent_id, client_id)
		SELECT id, $3 FROM agents WHERE owner_id = $1 AND id = $2
		RETURNING id
	`, owner, agent, client).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnavailable
	}
	return id, err
}

func (s Store) revokeMCPRead(ctx context.Context, owner OwnerID, id mcpGrantID) error {
	return changed(s.db.ExecContext(ctx, `
		UPDATE mcp_read_grants g
		SET revoked_at = COALESCE(g.revoked_at, statement_timestamp())
		FROM agents a
		WHERE g.id = $2 AND g.agent_id = a.id AND a.owner_id = $1
	`, owner, id))
}
