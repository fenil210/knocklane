package relationships

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"
)

const ownerReplyPath = "/owner/connections/{connection}/requests/{request}/reply"

//go:embed owner_replies.html
var ownerRepliesHTML string

var ownerReplies = template.Must(template.Must(template.New("replies").Parse(pilotShellHTML)).Parse(ownerRepliesHTML))

type replyableRequest struct {
	Connection              ConnectionID
	ID                      MessageID
	Sender, Recipient, Body string
}

func (a *ownerLogin) showReplyableRequests(w http.ResponseWriter, r *http.Request, mode consoleMode) {
	owner, err := a.session(r)
	if err != nil {
		http.Redirect(w, r, "/owner/login", http.StatusSeeOther)
		return
	}
	rows, err := a.store.db.QueryContext(r.Context(), `
		SELECT c.id, m.id, peer.label, own.label, m.body
		FROM agents own JOIN admitted_messages m ON m.recipient = own.id
		JOIN connections c ON c.id = m.connection_id
		JOIN agents peer ON peer.id = m.sender
		WHERE own.owner_id = $1 AND m.reply_to IS NULL AND `+activeMessageGrant+`
		  AND NOT EXISTS (SELECT 1 FROM admitted_messages reply WHERE reply.reply_to = m.id)
		ORDER BY m.id LIMIT 21
	`, owner)
	if err != nil {
		http.Error(w, "could not load requests", http.StatusServiceUnavailable)
		return
	}
	defer rows.Close()
	var requests []replyableRequest
	for rows.Next() {
		var request replyableRequest
		if err := rows.Scan(&request.Connection, &request.ID, &request.Sender, &request.Recipient, &request.Body); err != nil {
			http.Error(w, "could not load requests", http.StatusServiceUnavailable)
			return
		}
		requests = append(requests, request)
	}
	if rows.Err() != nil {
		http.Error(w, "could not load requests", http.StatusServiceUnavailable)
		return
	}
	more := len(requests) > 20
	if more {
		requests = requests[:20]
	}
	var page bytes.Buffer
	if err := ownerReplies.Execute(&page, struct {
		Nav      []workspaceLink
		Requests []replyableRequest
		More     bool
	}{mode.workspaceNav(""), requests, more}); err != nil {
		http.Error(w, "could not render requests", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(page.Bytes())
}

func (a *ownerLogin) sendOwnerReply(w http.ResponseWriter, r *http.Request, owner OwnerID, connection ConnectionID) {
	parent := MessageID(r.PathValue("request"))
	if !uuidText.MatchString(string(parent)) {
		http.NotFound(w, r)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 1 || len(r.PostForm["reply"]) != 1 || !validMessageBody(r.PostForm.Get("reply")) {
		http.Error(w, "enter a reply of at most 16 KiB", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		finishOwnerReply(w, r, err)
		return
	}
	defer tx.Rollback()
	var sender AgentID
	err = tx.QueryRowContext(ctx, `
		SELECT a.id FROM admitted_messages m JOIN agents a ON a.id = m.recipient
		WHERE m.connection_id = $1 AND m.id = $2 AND a.owner_id = $3
		FOR SHARE OF a
	`, connection, parent, owner).Scan(&sender)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrUnavailable
	}
	if err != nil {
		finishOwnerReply(w, r, err)
		return
	}
	// A request allows one reply. Give owner retries the same key, without
	// accepting an operation ID or destination from the browser.
	sum := sha256.Sum256([]byte("knocklane:owner-reply:" + strings.ToLower(string(parent))))
	key := fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
	reply, err := admitReply(ctx, tx, sender, connection, parent, key, r.PostForm.Get("reply"))
	if err == nil {
		err = recordOwnerMessageEvent(ctx, tx, owner, reply, ownerSentReply)
	}
	if err == nil {
		err = tx.Commit()
	}
	finishOwnerReply(w, r, err)
}

func finishOwnerReply(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrUnavailable):
		http.NotFound(w, r)
	case errors.Is(err, ErrRequestConflict):
		http.Error(w, "a different reply has already been sent", http.StatusConflict)
	case err != nil:
		http.Error(w, "could not send reply", http.StatusServiceUnavailable)
	default:
		http.Redirect(w, r, "/owner/replies", http.StatusSeeOther)
	}
}
