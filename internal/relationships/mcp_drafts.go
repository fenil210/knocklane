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

type replyDraftInput struct {
	draftInput
	Parent MessageID `json:"message_id" jsonschema:"The approved request from your Knocklane inbox, not a reply"`
}

type draftReceipt struct {
	ID     string `json:"draft_id"`
	Status string `json:"status"`
}

func registerDraftTools(server *mcp.Server, s Store, metadata string) {
	scope := mcp.Meta{"securitySchemes": []map[string]any{
		{"type": "oauth2", "scopes": []string{mcpReadScope, mcpDraftScope}},
	}}
	mcp.AddTool(server, &mcp.Tool{
		Name:        "knocklane_draft_request",
		Description: "Save a private, unsent request for your owner to review in Knocklane. Never sends to the peer.",
		Meta:        scope,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in draftInput) (*mcp.CallToolResult, draftReceipt, error) {
		return proposeMCPDraft(ctx, s, metadata, in, "")
	})
	mcp.AddTool(server, &mcp.Tool{
		Name:        "knocklane_draft_reply",
		Description: "Propose an unsent reply to an approved inbox request. Your owner reviews and sends it in Knocklane.",
		Meta:        scope,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in replyDraftInput) (*mcp.CallToolResult, draftReceipt, error) {
		if !uuidText.MatchString(string(in.Parent)) {
			return nil, draftReceipt{}, errors.New("reply draft unavailable")
		}
		return proposeMCPDraft(ctx, s, metadata, in.draftInput, in.Parent)
	})
	mcp.AddTool(server, &mcp.Tool{
		Name:        "knocklane_list_peers",
		Description: "Find connected agents that can receive new requests, and get their connection IDs for drafting.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
		Meta:        scope,
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in peerCursor) (*mcp.CallToolResult, peerPage, error) {
		if !hasDraftScope(ctx) {
			return draftScopeRequired(metadata), peerPage{}, nil
		}
		if in.After != "" && !uuidText.MatchString(string(in.After)) {
			return nil, peerPage{}, errors.New("invalid peer cursor")
		}
		peers, err := asMCPReader(ctx, s, func(tx *sql.Tx, agent AgentID) (peerPage, error) {
			return listDraftPeers(ctx, tx, agent, in.After)
		})
		return nil, peers, err
	})
}

func hasDraftScope(ctx context.Context) bool {
	token := auth.TokenInfoFromContext(ctx)
	return token != nil && slices.Contains(token.Scopes, mcpDraftScope)
}

func draftScopeRequired(metadata string) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{&mcp.TextContent{Text: "Connect again to request private draft permission."}},
		Meta:    mcp.Meta{"mcp/www_authenticate": []string{`Bearer error="insufficient_scope", resource_metadata="` + metadata + `", scope="` + mcpReadScope + " " + mcpDraftScope + `"`}},
	}
}

func proposeMCPDraft(ctx context.Context, s Store, metadata string, in draftInput, parent MessageID) (*mcp.CallToolResult, draftReceipt, error) {
	if !hasDraftScope(ctx) {
		return draftScopeRequired(metadata), draftReceipt{}, nil
	}
	denied := errors.New("draft unavailable")
	if !uuidText.MatchString(in.Connection) || !uuidText.MatchString(in.Key) || !validMessageBody(in.Body) {
		return nil, draftReceipt{}, denied
	}
	reader, ok := auth.TokenInfoFromContext(ctx).Extra["knocklane_reader"].(mcpReader)
	if !ok {
		return nil, draftReceipt{}, denied
	}
	receipt, err := s.saveMCPDraft(ctx, reader, in, parent)
	if err != nil {
		return nil, draftReceipt{}, denied
	}
	return nil, receipt, nil
}

type peerCursor struct {
	After ConnectionID `json:"after,omitempty" jsonschema:"Next cursor from the previous page"`
}

type draftPeer struct {
	Connection ConnectionID `json:"connection_id"`
	Label      string       `json:"agent_label"`
	Incoming   IncomingMode `json:"incoming_policy"`
}

type peerPage struct {
	Peers     []draftPeer  `json:"peers"`
	NextAfter ConnectionID `json:"next_after,omitempty"`
}

func listDraftPeers(ctx context.Context, tx *sql.Tx, agent AgentID, after ConnectionID) (peerPage, error) {
	const limit = 20
	rows, err := tx.QueryContext(ctx, `
 SELECT c.id, peer.label, CASE WHEN own.id=c.inviter THEN c.incoming_from_inviter ELSE c.incoming_from_invitee END
 FROM connections c JOIN agents own ON own.id=$1 AND own.id IN (c.inviter,c.invitee)
 JOIN agents peer ON peer.id=CASE WHEN own.id=c.inviter THEN c.invitee ELSE c.inviter END
 WHERE c.accepted_at IS NOT NULL AND c.revoked_at IS NULL AND peer.owner_id<>own.owner_id
   AND (NULLIF($2,'') IS NULL OR c.id>NULLIF($2,'')::uuid)
   AND CASE WHEN own.id=c.inviter THEN c.incoming_from_inviter ELSE c.incoming_from_invitee END IN ('ask','allow')
 ORDER BY c.id LIMIT $3`, agent, after, limit+1)
	if err != nil {
		return peerPage{}, err
	}
	defer rows.Close()
	page := peerPage{Peers: make([]draftPeer, 0, limit)}
	for rows.Next() {
		var peer draftPeer
		if err := rows.Scan(&peer.Connection, &peer.Label, &peer.Incoming); err != nil {
			return peerPage{}, err
		}
		if len(page.Peers) == limit {
			page.NextAfter = page.Peers[limit-1].Connection
			break
		}
		page.Peers = append(page.Peers, peer)
	}
	return page, rows.Err()
}

func (s Store) saveMCPDraft(ctx context.Context, reader mcpReader, in draftInput, parent MessageID) (draftReceipt, error) {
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
	connection := ConnectionID(in.Connection)
	if parent == "" {
		pair, err := findOwnerSendPair(ctx, tx, reader.owner, connection)
		if err != nil || pair.Sender != agent {
			return draftReceipt{}, ErrUnavailable
		}
	} else if _, _, err := lockReplyParent(ctx, tx, agent, connection, parent); err != nil {
		return draftReceipt{}, err
	}

	if _, err = tx.ExecContext(ctx, `DELETE FROM mcp_request_drafts WHERE grant_id=$1 AND expires_at<=statement_timestamp()`, reader.grant); err != nil {
		return draftReceipt{}, err
	}
	var receipt draftReceipt
	var same bool
	err = tx.QueryRowContext(ctx, `SELECT id, CASE WHEN sent_id IS NULL THEN 'awaiting_owner' ELSE 'submitted' END, connection_id=$3 AND body=$4 AND reply_to IS NOT DISTINCT FROM NULLIF($5,'')::uuid
   FROM mcp_request_drafts WHERE grant_id=$1 AND request_key=$2`, reader.grant, in.Key, in.Connection, in.Body, parent).Scan(&receipt.ID, &receipt.Status, &same)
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
  INSERT INTO mcp_request_drafts(grant_id,connection_id,request_key,body,reply_to)
  SELECT $1,$2,$3,$4,NULLIF($5,'')::uuid WHERE
    (SELECT count(*) FROM mcp_request_drafts WHERE grant_id=$1) < 16
  RETURNING id`, reader.grant, in.Connection, in.Key, in.Body, parent).Scan(&receipt.ID)
	if err != nil {
		return draftReceipt{}, err
	}
	receipt.Status = "awaiting_owner"
	return receipt, tx.Commit()
}

const draftPagePath = "/owner/drafts"

//go:embed mcp_drafts.html
var draftPageHTML string
var draftPage = template.Must(template.Must(template.New("drafts").Parse(pilotShellHTML)).Parse(draftPageHTML))

func (a *ownerLogin) showMCPDrafts(w http.ResponseWriter, r *http.Request, mode consoleMode) {
	owner, err := a.session(r)
	if err != nil {
		http.Redirect(w, r, "/owner/login", http.StatusSeeOther)
		return
	}
	rows, err := a.store.db.QueryContext(r.Context(), `
 SELECT d.id, own.label, peer.label, d.body, m.body
 FROM mcp_request_drafts d JOIN mcp_read_grants g ON g.id=d.grant_id
 JOIN agents own ON own.id=g.agent_id JOIN connections c ON c.id=d.connection_id
 JOIN agents peer ON peer.id=CASE WHEN c.inviter=own.id THEN c.invitee ELSE c.inviter END
 LEFT JOIN admitted_messages m ON m.id=d.reply_to AND m.connection_id=c.id AND m.recipient=own.id AND m.reply_to IS NULL
 WHERE own.owner_id=$1 AND d.sent_id IS NULL AND d.expires_at>statement_timestamp()
   AND g.drafts_allowed AND g.revoked_at IS NULL AND c.revoked_at IS NULL AND c.accepted_at IS NOT NULL
   AND (c.inviter=own.id OR c.invitee=own.id)
   AND ((d.reply_to IS NULL AND
         CASE WHEN c.inviter=own.id THEN c.incoming_from_inviter ELSE c.incoming_from_invitee END IN ('ask','allow'))
        OR (m.id IS NOT NULL AND `+activeMessageGrant+`
          AND NOT EXISTS (SELECT 1 FROM admitted_messages reply WHERE reply.reply_to=m.id)))
 ORDER BY d.expires_at,d.id LIMIT 50`, owner)
	if err != nil {
		http.Error(w, "could not load drafts", 503)
		return
	}
	defer rows.Close()
	type draft struct {
		ID, Sender, Peer, Body string
		Parent                 sql.NullString
	}
	var drafts []draft
	for rows.Next() {
		var d draft
		if err := rows.Scan(&d.ID, &d.Sender, &d.Peer, &d.Body, &d.Parent); err != nil {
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
	if err = draftPage.Execute(&page, struct {
		Nav    []workspaceLink
		Drafts []draft
	}{mode.workspaceNav(""), drafts}); err != nil {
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
	var parent MessageID
	err = tx.QueryRowContext(ctx, `
 SELECT connection_id,body,sent_id,COALESCE(reply_to::text,'') FROM mcp_request_drafts
 WHERE id=$1 AND grant_id=$2 AND expires_at>statement_timestamp()
 FOR UPDATE`, id, grant).Scan(&connection, &body, &sent, &parent)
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
	var msg MessageID
	action := ownerSentRequest
	if parent != "" {
		action = ownerSentReply
		msg, err = admitReply(ctx, tx, agent, connection, parent, id, body)
	} else {
		pair, lookupErr := findOwnerSendPair(ctx, tx, owner, connection)
		if lookupErr != nil {
			return lookupErr
		}
		if pair.Sender != agent {
			return ErrUnavailable
		}
		msg, err = admitMessage(ctx, tx, agent, connection, pair.Recipient, id, body)
	}
	if err != nil {
		return err
	}
	if err = recordOwnerMessageEvent(ctx, tx, owner, msg, action); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE mcp_request_drafts SET sent_id=$2 WHERE id=$1`, id, msg); err != nil {
		return err
	}
	return tx.Commit()
}
