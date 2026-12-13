package relationships

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"html/template"
	"net/http"
	"time"
)

type ownerMessageAction string

const (
	ownerApprovedRequest ownerMessageAction = "request_approved"
	ownerDeniedRequest   ownerMessageAction = "request_denied"
	ownerSentReply       ownerMessageAction = "reply_sent"
	ownerSentRequest     ownerMessageAction = "request_sent"
)

func recordOwnerMessageEvent(ctx context.Context, tx *sql.Tx, owner OwnerID, message MessageID, action ownerMessageAction) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO owner_message_events (owner_id, message_id, action)
		VALUES ($1, $2, $3) ON CONFLICT DO NOTHING
	`, owner, message, action)
	return err
}

//go:embed owner_audit.html
var ownerAuditHTML string

var ownerAudit = template.Must(template.Must(template.New("activity").Parse(pilotShellHTML)).Parse(ownerAuditHTML))

type ownerActivityEntry struct {
	Action ownerMessageAction
	At     time.Time
}

func (a *ownerLogin) showOwnerActivity(w http.ResponseWriter, r *http.Request, mode consoleMode) {
	owner, err := a.session(r)
	if err != nil {
		http.Redirect(w, r, "/owner/login", http.StatusSeeOther)
		return
	}
	rows, err := a.store.db.QueryContext(r.Context(), `
		SELECT action, recorded_at FROM owner_message_events
		WHERE owner_id = $1
		ORDER BY recorded_at DESC, message_id DESC LIMIT 50
	`, owner)
	if err != nil {
		http.Error(w, "could not load activity", http.StatusServiceUnavailable)
		return
	}
	defer rows.Close()
	var activity []ownerActivityEntry
	for rows.Next() {
		var event ownerActivityEntry
		if err := rows.Scan(&event.Action, &event.At); err != nil {
			http.Error(w, "could not load activity", http.StatusServiceUnavailable)
			return
		}
		event.At = event.At.UTC()
		activity = append(activity, event)
	}
	if rows.Err() != nil {
		http.Error(w, "could not load activity", http.StatusServiceUnavailable)
		return
	}
	var output bytes.Buffer
	if err := ownerAudit.Execute(&output, struct {
		Nav     []workspaceLink
		Entries []ownerActivityEntry
	}{mode.workspaceNav(""), activity}); err != nil {
		http.Error(w, "could not render activity", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(output.Bytes())
}
