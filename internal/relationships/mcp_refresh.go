package relationships

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const mcpRefreshType = "knocklane-refresh+jwt"

var errMCPScope = errors.New("invalid MCP scope")

type mcpRefreshBinding struct {
	Grant      mcpGrantID `json:"knocklane_grant"`
	Client     string     `json:"client_id"`
	Redirect   string     `json:"redirect_uri"`
	Generation *int64     `json:"generation"`
}

func parseMCPRefresh(raw, issuer string, key ed25519.PublicKey, client mcpClient) (OwnerID, mcpRefreshBinding, error) {
	var claims jwt.Claims
	var b mcpRefreshBinding
	token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.EdDSA})
	if err != nil || len(token.Headers) != 1 || token.Headers[0].ExtraHeaders["typ"] != mcpRefreshType ||
		token.Claims(key, &claims, &b) != nil || claims.Expiry == nil || len(claims.Audience) != 1 ||
		claims.ValidateWithLeeway(jwt.Expected{Issuer: issuer, AnyAudience: jwt.Audience{client.resource}, Time: time.Now()}, 0) != nil ||
		!uuidText.MatchString(claims.Subject) || !uuidText.MatchString(string(b.Grant)) || b.Client != client.id ||
		b.Redirect != client.redirect || b.Generation == nil || *b.Generation < 0 {
		return "", mcpRefreshBinding{}, ErrUnavailable
	}
	return OwnerID(claims.Subject), b, nil
}

// A grant row is the single writer for rotation, replay and owner disconnect.
// Earlier signed generations remain recognizable without storing token history.
func (s Store) rotateMCPRefresh(ctx context.Context, owner OwnerID, refresh mcpRefreshBinding, requestedScope string, sign func(mcpInstallation) (mcpTokenResponse, error)) (mcpTokenResponse, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return mcpTokenResponse{}, err
	}
	defer tx.Rollback()
	current := mcpInstallation{id: refresh.Grant, owner: owner}
	err = tx.QueryRowContext(ctx, `
		SELECT g.agent_id, g.drafts_allowed, g.refresh_generation, g.refresh_expires_at
		FROM mcp_read_grants g JOIN agents a ON a.id = g.agent_id
		WHERE g.id = $1 AND g.client_id = $2 AND a.owner_id = $3
		  AND g.revoked_at IS NULL AND g.refresh_expires_at > clock_timestamp()
		FOR UPDATE OF g
	`, refresh.Grant, refresh.Client, owner).Scan(&current.agent, &current.drafts, &current.refreshGeneration, &current.refreshExpires)
	if errors.Is(err, sql.ErrNoRows) {
		return mcpTokenResponse{}, ErrUnavailable
	}
	if err != nil {
		return mcpTokenResponse{}, err
	}
	if *refresh.Generation < current.refreshGeneration {
		if _, err := tx.ExecContext(ctx, "UPDATE mcp_read_grants SET revoked_at = clock_timestamp() WHERE id = $1", current.id); err != nil {
			return mcpTokenResponse{}, err
		}
		if err := tx.Commit(); err != nil {
			return mcpTokenResponse{}, err
		}
		return mcpTokenResponse{}, ErrUnavailable
	}
	if *refresh.Generation != current.refreshGeneration || !current.refreshExpires.After(time.Now()) {
		return mcpTokenResponse{}, ErrUnavailable
	}
	scope := strings.Join(strings.Fields(requestedScope), " ")
	if scope != "" && scope != tokenScope(current.drafts) &&
		!(current.drafts && scope == mcpDraftScope+" "+mcpReadScope) {
		return mcpTokenResponse{}, errMCPScope
	}
	current.refreshGeneration++
	if _, err := tx.ExecContext(ctx, "UPDATE mcp_read_grants SET refresh_generation = $2 WHERE id = $1", current.id, current.refreshGeneration); err != nil {
		return mcpTokenResponse{}, err
	}
	tokens, err := sign(current)
	if err != nil {
		return mcpTokenResponse{}, err
	}
	if err := tx.Commit(); err != nil {
		return mcpTokenResponse{}, err
	}
	return tokens, nil
}
