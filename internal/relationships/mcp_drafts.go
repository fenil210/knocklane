package relationships

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"html/template"
	"net/http"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type draftInput struct {
	Connection string `json:"connection_id" jsonschema:"The existing connection to the intended peer"`
	Key        string `json:"request_key" jsonschema:"A fresh UUID for this draft; reuse it only to retry the same draft"`
	Body       string `json:"body" jsonschema:"Exact plain text for your owner to review before sending"`
}

type draftReceipt struct {
	ID     string `json:"draft_id"`
	Status string `json:"status"`
}

func registerDraftTool(server *mcp.Server, s Store, metadata string) {
	mcp.AddTool(server, &mcp.Tool{
		Name:        "knocklane_draft_request",
		Description: "Save a private, unsent request for your owner to review in Knocklane. Never sends to the peer.",
		Meta: mcp.Meta{"securitySchemes": []map[string]any{
			{"type": "oauth2", "scopes": []string{mcpReadScope, mcpDraftScope}},
		}},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in draftInput) (*mcp.CallToolResult, draftReceipt, error) {
		token := auth.TokenInfoFromContext(ctx)
		denied := errors.New("request draft unavailable")
		if token == nil || !slices.Contains(token.Scopes, mcpDraftScope) {
			return &mcp.CallToolResult{
				IsError: true,
				Content: []mcp.Content{&mcp.TextContent{Text: "Connect again to request private draft permission."}},
				Meta:    mcp.Meta{"mcp/www_authenticate": []string{`Bearer error="insufficient_scope", resource_metadata="` + metadata + `", scope="` + mcpReadScope + " " + mcpDraftScope + `"`}},
			}, draftReceipt{}, nil
		}
		if !uuidText.MatchString(in.Connection) || !uuidText.MatchString(in.Key) || !validMessageBody(in.Body) {
			return nil, draftReceipt{}, denied
		}
		reader, ok := token.Extra["knocklane_reader"].(mcpReader)
		if !ok {
			return nil, draftReceipt{}, denied
		}
		receipt, err := s.saveMCPDraft(ctx, reader, in)
		if err != nil {
			return nil, draftReceipt{}, denied
		}
		return nil, receipt, nil
	})
}

func (s Store) saveMCPDraft(ctx context.Context, reader mcpReader, in draftInput) (draftReceipt, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return draftReceipt{}, err
	}
	defer tx.Rollback()
	var agent AgentID
	// Serializes quota/de-duplication with other drafts and a concurrent disconnect.
	err = tx.QueryRowContext(ctx, `
 SELECT a.id FROM mcp_read_grants g JOIN agents a ON a.id=g.agent_id
 WHERE g.id=$1 AND a.owner_id=$2 AND a.id=$3 AND g.client_id=$4
   AND g.drafts_allowed AND g.revoked_at IS NULL
 FOR UPDATE OF g`, reader.grant, reader.owner, reader.agent, reader.client).Scan(&agent)
	if err != nil {
		return draftReceipt{}, err
	}
	pair, err := findOwnerSendPair(ctx, tx, reader.owner, ConnectionID(in.Connection))
	if err != nil || pair.Sender != agent {
		return draftReceipt{}, ErrUnavailable
	}

	if _, err = tx.ExecContext(ctx, `DELETE FROM mcp_request_drafts WHERE grant_id=$1 AND expires_at<=statement_timestamp()`, reader.grant); err != nil {
		return draftReceipt{}, err
	}
	var receipt draftReceipt
	var same bool
	err = tx.QueryRowContext(ctx, `SELECT id, CASE WHEN sent_id IS NULL THEN 'awaiting_owner' ELSE 'submitted' END, connection_id=$3 AND body=$4
   FROM mcp_request_drafts WHERE grant_id=$1 AND request_key=$2`, reader.grant, in.Key, in.Connection, in.Body).Scan(&receipt.ID, &receipt.Status, &same)
	if err == nil {
		if !same {
			return draftReceipt{}, ErrRequestConflict
		}
		return receipt, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return draftReceipt{}, err
	}
	err = tx.QueryRowContext(ctx, `
  INSERT INTO mcp_request_drafts(grant_id,connection_id,request_key,body)
  SELECT $1,$2,$3,$4 WHERE
    (SELECT count(*) FROM mcp_request_drafts WHERE grant_id=$1) < 16
  RETURNING id`, reader.grant, in.Connection, in.Key, in.Body).Scan(&receipt.ID)
	if err != nil {
		return draftReceipt{}, err
	}
	receipt.Status = "awaiting_owner"
	return receipt, tx.Commit()
}

const draftPagePath = "/owner/drafts"

//go:embed mcp_drafts.html
var draftPageHTML string
var draftPage = template.Must(template.New("drafts").Parse(draftPageHTML))

func (a *ownerLogin) showMCPDrafts(w http.ResponseWriter, r *http.Request) {
	owner, err := a.session(r)
	if err != nil {
		http.Redirect(w, r, "/owner/login", http.StatusSeeOther)
		return
	}
	rows, err := a.store.db.QueryContext(r.Context(), `
 SELECT d.id, own.label, peer.label, d.body
 FROM mcp_request_drafts d JOIN mcp_read_grants g ON g.id=d.grant_id
 JOIN agents own ON own.id=g.agent_id JOIN connections c ON c.id=d.connection_id
 JOIN agents peer ON peer.id=CASE WHEN c.inviter=own.id THEN c.invitee ELSE c.inviter END
 WHERE own.owner_id=$1 AND d.sent_id IS NULL AND d.expires_at>statement_timestamp()
   AND g.drafts_allowed AND g.revoked_at IS NULL AND c.revoked_at IS NULL AND c.accepted_at IS NOT NULL
   AND (c.inviter=own.id OR c.invitee=own.id)
   AND CASE WHEN c.inviter=own.id THEN c.incoming_from_inviter ELSE c.incoming_from_invitee END IN ('ask','allow')
 ORDER BY d.expires_at,d.id LIMIT 50`, owner)
	if err != nil {
		http.Error(w, "could not load drafts", 503)
		return
	}
	defer rows.Close()
	type draft struct{ ID, Sender, Peer, Body string }
	var drafts []draft
	for rows.Next() {
		var d draft
		if err := rows.Scan(&d.ID, &d.Sender, &d.Peer, &d.Body); err != nil {
			http.Error(w, "could not load drafts", 503)
			return
		}
		drafts = append(drafts, d)
	}
	if rows.Err() != nil {
		http.Error(w, "could not load drafts", 503)
		return
	}
	var page bytes.Buffer
	if err = draftPage.Execute(&page, drafts); err != nil {
		http.Error(w, "could not show drafts", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(page.Bytes())
}

func (a *ownerLogin) decideMCPDraft(w http.ResponseWriter, r *http.Request, owner OwnerID) {
	id := r.PathValue("draft")
	r.Body = http.MaxBytesReader(w, r.Body, 64)
	if !uuidText.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 1 || len(r.PostForm["decision"]) != 1 {
		http.Error(w, "invalid draft decision", 400)
		return
	}
	decision := r.PostForm.Get("decision")
	if decision != "send" && decision != "discard" {
		http.Error(w, "invalid draft decision", 400)
		return
	}
	err := a.store.decideDraft(r.Context(), owner, id, decision == "send")
	switch {
	case errors.Is(err, ErrUnavailable), errors.Is(err, sql.ErrNoRows):
		http.NotFound(w, r)
	case errors.Is(err, ErrRequestConflict):
		http.Error(w, "request conflicts with an existing send", 409)
	case err != nil:
		http.Error(w, "could not save draft decision", 503)
	default:
		http.Redirect(w, r, draftPagePath, http.StatusSeeOther)
	}
}

func (s Store) decideDraft(ctx context.Context, owner OwnerID, id string, send bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var grant mcpGrantID
	var agent AgentID
	// Lock grant before draft so disconnect and proposal cannot cross this decision.
	err = tx.QueryRowContext(ctx, `
 SELECT g.id,g.agent_id FROM mcp_read_grants g
 JOIN agents a ON a.id=g.agent_id JOIN mcp_request_drafts d ON d.grant_id=g.id
 WHERE d.id=$1 AND a.owner_id=$2 AND g.drafts_allowed AND g.revoked_at IS NULL
 FOR UPDATE OF g`, id, owner).Scan(&grant, &agent)
	if err != nil {
		return err
	}
	var connection ConnectionID
	var body string
	var sent sql.NullString
	err = tx.QueryRowContext(ctx, `
 SELECT connection_id,body,sent_id FROM mcp_request_drafts
 WHERE id=$1 AND grant_id=$2 AND expires_at>statement_timestamp()
 FOR UPDATE`, id, grant).Scan(&connection, &body, &sent)
	if err != nil {
		return err
	}
	if sent.Valid {
		if !send {
			return ErrRequestConflict
		}
		return tx.Commit()
	}
	if !send {
		_, err = tx.ExecContext(ctx, `DELETE FROM mcp_request_drafts WHERE id=$1`, id)
		if err != nil {
			return err
		}
		return tx.Commit()
	}
	pair, err := findOwnerSendPair(ctx, tx, owner, connection)
	if err != nil {
		return err
	}
	if pair.Sender != agent {
		return ErrUnavailable
	}
	msg, err := admitMessage(ctx, tx, agent, connection, pair.Recipient, id, body)
	if err != nil {
		return err
	}
	if err = recordOwnerMessageEvent(ctx, tx, owner, msg, ownerSentRequest); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE mcp_request_drafts SET sent_id=$2 WHERE id=$1`, id, msg); err != nil {
		return err
	}
	return tx.Commit()
}
