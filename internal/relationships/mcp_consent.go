package relationships

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"strconv"
)

var mcpVerifier = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// mcpClient is a pre-registered public client with one exact redirect and
// resource. This local pilot does not accept arbitrary client registration.
type mcpClient struct {
	id, redirect, resource string
}

func (c mcpClient) valid() bool {
	if len(c.id) == 0 || len(c.id) > 255 {
		return false
	}
	resource, err := url.Parse(c.resource)
	if err != nil || !validMCPHTTPSURL(resource) {
		return false
	}
	redirect, err := url.Parse(c.redirect)
	if err != nil {
		return false
	}
	if validMCPHTTPSURL(redirect) {
		return true
	}
	// Some desktop clients receive authorization codes on a local HTTP
	// listener. Only a pre-registered, fixed localhost port is allowed.
	port, err := strconv.ParseUint(redirect.Port(), 10, 16)
	return err == nil && port != 0 &&
		c.redirect == "http://localhost:"+strconv.FormatUint(port, 10)+"/callback"
}

func validMCPHTTPSURL(u *url.URL) bool {
	return u.Scheme == "https" && u.Hostname() != "" && u.Fragment == "" && u.User == nil
}

type mcpInstallation struct {
	id     mcpGrantID
	owner  OwnerID
	agent  AgentID
	drafts bool
}

// approveMCPConsent is called after explicit owner approval. Only the hash of
// the one-time code is stored. The grant itself does not exist until exchange.
func (s Store) approveMCPConsent(ctx context.Context, owner OwnerID, agent AgentID, client mcpClient, challenge string) (string, error) {
	pkce, ok := decodeMCPSecret(challenge)
	if !ok || !client.valid() {
		return "", ErrUnavailable
	}
	return writeMCPConsentCode(ctx, s.db, owner, agent, client, pkce, false)
}

type consentWriter interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func writeMCPConsentCode(ctx context.Context, writer consentWriter, owner OwnerID, agent AgentID, client mcpClient, challenge []byte, drafts bool) (string, error) {
	raw, digest, err := randomMCPSecret()
	if err != nil {
		return "", err
	}
	err = changed(writer.ExecContext(ctx, `
		INSERT INTO mcp_consent_codes (digest, owner_id, agent_id, client_id, redirect_uri, resource, challenge, drafts_allowed, expires_at)
		SELECT $1, owner_id, id, $4, $5, $6, $7, $8, statement_timestamp() + interval '5 minutes'
		FROM agents WHERE owner_id = $2 AND id = $3
	`, digest[:], owner, agent, client.id, client.redirect, client.resource, challenge, drafts))
	if err != nil {
		return "", err
	}
	return raw, nil
}

// exchangeMCPConsent consumes a code and creates exactly one grant in the
// transaction that creates the signed response. A signing failure rolls back.
func (s Store) exchangeMCPConsent(ctx context.Context, client mcpClient, code, verifier string, sign func(mcpInstallation) (string, error)) (string, error) {
	secret, ok := decodeMCPSecret(code)
	if !ok || !mcpVerifier.MatchString(verifier) {
		return "", ErrUnavailable
	}
	digest := sha256.Sum256(secret)
	challenge := sha256.Sum256([]byte(verifier))
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var binding mcpInstallation
	err = tx.QueryRowContext(ctx, `
		WITH consumed AS (
		  DELETE FROM mcp_consent_codes c USING agents a
		  WHERE c.digest = $1 AND c.client_id = $2 AND c.redirect_uri = $3 AND c.resource = $4
		    AND c.challenge = $5 AND c.expires_at > statement_timestamp()
		    AND a.id = c.agent_id AND a.owner_id = c.owner_id
		  RETURNING c.agent_id, c.owner_id, c.client_id, c.drafts_allowed
		), created AS (
		  INSERT INTO mcp_read_grants (agent_id, client_id, drafts_allowed)
		  SELECT agent_id, client_id, drafts_allowed FROM consumed RETURNING id
		)
		SELECT created.id, consumed.owner_id, consumed.agent_id, consumed.drafts_allowed FROM created CROSS JOIN consumed
	`, digest[:], client.id, client.redirect, client.resource, challenge[:]).Scan(&binding.id, &binding.owner, &binding.agent, &binding.drafts)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrUnavailable
	}
	if err != nil {
		return "", err
	}
	token, err := sign(binding)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return token, nil
}

func decodeMCPSecret(raw string) ([]byte, bool) {
	if len(raw) != 43 {
		return nil, false
	}
	secret, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	return secret, err == nil && len(secret) == 32
}

func randomMCPSecret() (string, [32]byte, error) {
	var key [32]byte
	_, err := rand.Read(key[:])
	return base64.RawURLEncoding.EncodeToString(key[:]), sha256.Sum256(key[:]), err
}
