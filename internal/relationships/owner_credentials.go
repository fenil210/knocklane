package relationships

import (
	"bytes"
	"database/sql"
	_ "embed"
	"errors"
	"html/template"
	"net/http"
	"time"
)

//go:embed owner_credentials.html
var ownerCredentialsHTML string

var ownerCredentials = template.Must(template.New("credentials").Parse(ownerCredentialsHTML))

const ownerCredentialPageSize = 50

type credentialInfo struct {
	ID        CredentialID
	ExpiresAt time.Time
}

type credentialPage struct {
	Agent       AgentID
	Label       string
	Credentials []credentialInfo
	NextAfter   CredentialID
	NewID       CredentialID
	Token       string
}

func (a *ownerLogin) showCredentials(w http.ResponseWriter, r *http.Request) {
	owner, err := a.session(r)
	if err != nil {
		http.Redirect(w, r, "/owner/login", http.StatusSeeOther)
		return
	}
	agent := AgentID(r.PathValue("agent"))
	if !uuidText.MatchString(string(agent)) {
		http.NotFound(w, r)
		return
	}
	after := r.URL.Query().Get("after")
	if after != "" && !uuidText.MatchString(after) {
		http.Error(w, "invalid credential cursor", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	page := credentialPage{Agent: agent}
	err = a.store.db.QueryRowContext(ctx, "SELECT label FROM agents WHERE id = $1 AND owner_id = $2", agent, owner).Scan(&page.Label)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "could not load credentials", http.StatusServiceUnavailable)
		return
	}
	rows, err := a.store.db.QueryContext(ctx, `
		SELECT c.id, c.expires_at FROM connector_credentials c
		JOIN agents a ON a.id = c.agent_id
		WHERE c.agent_id = $1 AND a.owner_id = $2 AND c.revoked_at IS NULL
		  AND c.expires_at > statement_timestamp()
		  AND c.id > COALESCE(NULLIF($3, '')::uuid, '00000000-0000-0000-0000-000000000000')
		ORDER BY c.id LIMIT $4
	`, agent, owner, after, ownerCredentialPageSize+1)
	if err != nil {
		http.Error(w, "could not load credentials", http.StatusServiceUnavailable)
		return
	}
	defer rows.Close()
	for rows.Next() {
		if len(page.Credentials) == ownerCredentialPageSize {
			page.NextAfter = page.Credentials[ownerCredentialPageSize-1].ID
			break
		}
		var c credentialInfo
		if err := rows.Scan(&c.ID, &c.ExpiresAt); err != nil {
			http.Error(w, "could not load credentials", http.StatusServiceUnavailable)
			return
		}
		page.Credentials = append(page.Credentials, c)
	}
	if rows.Err() != nil {
		http.Error(w, "could not load credentials", http.StatusServiceUnavailable)
		return
	}
	renderCredentials(w, page)
}

func (a *ownerLogin) issueCredential(w http.ResponseWriter, r *http.Request, owner OwnerID) {
	agent := AgentID(r.PathValue("agent"))
	if !uuidText.MatchString(string(agent)) {
		http.NotFound(w, r)
		return
	}
	id, token, err := a.store.IssueConnector(r.Context(), owner, agent)
	if errors.Is(err, ErrUnavailable) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "could not issue credential", http.StatusServiceUnavailable)
		return
	}
	renderCredentials(w, credentialPage{Agent: agent, NewID: id, Token: token})
}

func (a *ownerLogin) revokeCredential(w http.ResponseWriter, r *http.Request, owner OwnerID) {
	id := CredentialID(r.PathValue("credential"))
	if !uuidText.MatchString(string(id)) {
		http.NotFound(w, r)
		return
	}
	if err := a.store.RevokeConnector(r.Context(), owner, id); errors.Is(err, ErrUnavailable) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		http.Error(w, "could not revoke credential", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/owner/agents", http.StatusSeeOther)
}

func renderCredentials(w http.ResponseWriter, page credentialPage) {
	var output bytes.Buffer
	if err := ownerCredentials.Execute(&output, page); err != nil {
		http.Error(w, "could not render credentials", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_, _ = w.Write(output.Bytes())
}
