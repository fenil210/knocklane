package relationships

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fenil210/knocklane/internal/pilotmcp"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const mcpReadScope = "knocklane:inbox:read"
const mcpDraftScope = "knocklane:request:draft"

func mcpScopes(enableDrafts bool) []string {
	if enableDrafts {
		return []string{mcpReadScope, mcpDraftScope}
	}
	return []string{mcpReadScope}
}

const mcpMetadataPath = "/.well-known/oauth-protected-resource/mcp"

type mcpReader struct {
	owner  OwnerID
	client string
	agent  AgentID
	grant  mcpGrantID
}

// privateMCP protects the read-only inbox using the configured resource and issuer.
func (s Store) privateMCP(resource, issuer string, key ed25519.PublicKey, enableDrafts bool) (http.Handler, error) {
	return s.privateMCPForClients(resource, issuer, key, enableDrafts, nil)
}

func (s Store) privateMCPForClients(resource, issuer string, key ed25519.PublicKey, enableDrafts bool, clients map[string]mcpRegistration) (http.Handler, error) {
	endpoint, err := url.Parse(resource)
	authority, authorityErr := url.Parse(issuer)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" ||
		endpoint.User != nil || endpoint.Path != "/mcp" || endpoint.RawPath != "" ||
		endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" ||
		authorityErr != nil || authority.Scheme != "https" || authority.Host == "" ||
		authority.User != nil || authority.RawQuery != "" || authority.ForceQuery || authority.Fragment != "" ||
		len(key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid private MCP resource or issuer configuration")
	}
	key = append(ed25519.PublicKey(nil), key...)
	protection := auth.RequireBearerToken(func(_ context.Context, raw string, _ *http.Request) (*auth.TokenInfo, error) {
		if len(raw) > 8192 {
			return nil, auth.ErrInvalidToken
		}
		token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.EdDSA})
		if err != nil || len(token.Headers) != 1 || token.Headers[0].ExtraHeaders["typ"] != "at+jwt" {
			return nil, auth.ErrInvalidToken
		}
		var claims jwt.Claims
		var binding struct {
			Agent  string `json:"knocklane_agent"`
			Grant  string `json:"knocklane_grant"`
			Client string `json:"client_id"`
			Scope  string `json:"scope"`
		}
		if err := token.Claims(key, &claims, &binding); err != nil ||
			claims.Expiry == nil || !uuidText.MatchString(claims.Subject) || !uuidText.MatchString(binding.Agent) ||
			!uuidText.MatchString(binding.Grant) || binding.Client == "" || len(binding.Client) > 255 ||
			len(claims.Audience) != 1 ||
			claims.ValidateWithLeeway(jwt.Expected{Issuer: issuer, AnyAudience: jwt.Audience{resource}, Time: time.Now()}, 0) != nil {
			return nil, auth.ErrInvalidToken
		}
		if clients != nil && clients[binding.Client].id == "" {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{
			Scopes: strings.Fields(binding.Scope), Expiration: claims.Expiry.Time(),
			Extra: map[string]any{"knocklane_reader": mcpReader{owner: OwnerID(claims.Subject), client: binding.Client, agent: AgentID(binding.Agent), grant: mcpGrantID(binding.Grant)}},
		}, nil
	}, &auth.RequireBearerTokenOptions{
		Scopes: []string{mcpReadScope}, ResourceMetadataURL: "https://" + endpoint.Host + mcpMetadataPath,
	})
	server := mcp.NewServer(&mcp.Implementation{Name: "knocklane-inbox", Version: "0.1.0"}, nil)
	toolAuth := mcp.Meta{"securitySchemes": []map[string]any{
		{"type": "oauth2", "scopes": []string{mcpReadScope}},
	}}
	pilotmcp.RegisterInbox(server, toolAuth, func(ctx context.Context, after string) (pilotmcp.InboxPage, error) {
		return asMCPReader(ctx, s, func(tx *sql.Tx, agent AgentID) (pilotmcp.InboxPage, error) {
			page, err := listInbox(ctx, tx, agent, MessageID(after))
			if err != nil {
				return pilotmcp.InboxPage{}, err
			}
			items := make([]pilotmcp.InboxEntry, 0, len(page.Messages))
			for _, m := range page.Messages {
				items = append(items, pilotmcp.InboxEntry{ConnectionID: string(m.Connection), MessageID: string(m.Message), ReplyTo: string(m.ReplyTo)})
			}
			return pilotmcp.InboxPage{Messages: items, NextAfter: string(page.NextAfter)}, nil
		})
	}, func(ctx context.Context, connection, message string) (string, error) {
		return asMCPReader(ctx, s, func(tx *sql.Tx, agent AgentID) (string, error) {
			return releaseMessage(ctx, tx, agent, ConnectionID(connection), MessageID(message))
		})
	})
	if enableDrafts {
		registerDraftTools(server, s, "https://"+endpoint.Host+mcpMetadataPath)
	}
	stream := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{
			Stateless: true, JSONResponse: true,
			// Named deployments may bind loopback behind ingress. The outer handler
			// still enforces the configured TLS Host and rejects foreign Origins.
			DisableLocalhostProtection: net.ParseIP(endpoint.Hostname()) == nil,
		})
	mux := http.NewServeMux()
	mux.Handle("/mcp", protection(stream))
	mux.HandleFunc("GET "+mcpMetadataPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"resource": resource, "authorization_servers": []string{issuer},
			"scopes_supported": mcpScopes(enableDrafts), "bearer_methods_supported": []string{"header"},
		})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.TLS == nil || r.Host != endpoint.Host || (r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "https://"+endpoint.Host) {
			http.Error(w, "invalid MCP origin", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		mux.ServeHTTP(w, r)
	}), nil
}

func asMCPReader[T any](ctx context.Context, s Store, op func(*sql.Tx, AgentID) (T, error)) (T, error) {
	var zero T
	token := auth.TokenInfoFromContext(ctx)
	if token == nil {
		return zero, errors.New("reader unavailable")
	}
	reader, ok := token.Extra["knocklane_reader"].(mcpReader)
	if !ok {
		return zero, errors.New("reader unavailable")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, errors.New("reader unavailable")
	}
	defer tx.Rollback()
	var agent AgentID
	if err := tx.QueryRowContext(ctx, `
		SELECT a.id FROM mcp_read_grants g
		JOIN agents a ON a.id = g.agent_id
		WHERE g.id = $1 AND g.client_id = $2 AND g.revoked_at IS NULL
		  AND a.id = $3 AND a.owner_id = $4
		FOR SHARE OF g
	`, reader.grant, reader.client, reader.agent, reader.owner).Scan(&agent); err != nil {
		return zero, errors.New("reader unavailable")
	}
	value, err := op(tx, agent)
	if err != nil {
		return zero, errors.New("message or inbox unavailable")
	}
	if err := tx.Commit(); err != nil {
		return zero, errors.New("reader unavailable")
	}
	return value, nil
}
