package relationships

import (
	"bytes"
	_ "embed"
	"errors"
	"html/template"
	"net/http"
)

//go:embed owner_installations.html
var ownerInstallationsHTML string
var ownerInstallations = template.Must(template.Must(template.New("installations").Parse(pilotShellHTML)).Parse(ownerInstallationsHTML))

const ownerInstallationsPageSize = 25

type ownerMCPProfile struct {
	Name, ClientID, Endpoint string
}

type ownerInstallation struct {
	ID            mcpGrantID
	Client, Agent string
	Active        bool
	Drafts        bool
}

func (a *ownerLogin) showMCPInstallations(w http.ResponseWriter, r *http.Request, mode consoleMode) {
	owner, err := a.session(r)
	if err != nil {
		http.Redirect(w, r, "/owner/login", http.StatusSeeOther)
		return
	}
	after := r.URL.Query().Get("after")
	if after != "" && !uuidText.MatchString(after) {
		http.Error(w, "invalid client cursor", http.StatusBadRequest)
		return
	}
	rows, err := a.store.db.QueryContext(r.Context(), `
		SELECT g.id, g.client_id, a.label, (g.refresh_expires_at > statement_timestamp()) IS TRUE, g.drafts_allowed
		FROM agents a JOIN mcp_read_grants g ON g.agent_id = a.id
		WHERE a.owner_id = $1 AND g.revoked_at IS NULL
		  AND g.id > COALESCE(NULLIF($2, '')::uuid, '00000000-0000-0000-0000-000000000000')
		ORDER BY g.id LIMIT $3
	`, owner, after, ownerInstallationsPageSize+1)
	if err != nil {
		http.Error(w, "could not load connected clients", http.StatusServiceUnavailable)
		return
	}
	defer rows.Close()
	data := struct {
		Installations []ownerInstallation
		NextAfter     mcpGrantID
		Profiles      []ownerMCPProfile
		Nav           []workspaceLink
	}{Profiles: a.mcpProfiles, Nav: mode.workspaceNav("/owner/installations")}
	for rows.Next() {
		if len(data.Installations) == ownerInstallationsPageSize {
			data.NextAfter = data.Installations[ownerInstallationsPageSize-1].ID
			break
		}
		var entry ownerInstallation
		if err := rows.Scan(&entry.ID, &entry.Client, &entry.Agent, &entry.Active, &entry.Drafts); err != nil {
			http.Error(w, "could not load connected clients", http.StatusServiceUnavailable)
			return
		}
		if registration, ok := a.mcpClients[entry.Client]; ok {
			entry.Client = registration.name
		} else {
			entry.Client = "Unavailable app"
			entry.Active = false
		}
		data.Installations = append(data.Installations, entry)
	}
	if rows.Err() != nil {
		http.Error(w, "could not load connected clients", http.StatusServiceUnavailable)
		return
	}
	var response bytes.Buffer
	if err := ownerInstallations.Execute(&response, data); err != nil {
		http.Error(w, "could not render connected clients", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(response.Bytes())
}

func (a *ownerLogin) revokeMCPInstallation(w http.ResponseWriter, r *http.Request, owner OwnerID) {
	id := r.PathValue("installation")
	if !uuidText.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	switch err := a.store.revokeMCPRead(r.Context(), owner, mcpGrantID(id)); {
	case errors.Is(err, ErrUnavailable):
		http.NotFound(w, r)
	case err != nil:
		http.Error(w, "could not disconnect client", http.StatusServiceUnavailable)
	default:
		http.Redirect(w, r, "/owner/installations", http.StatusSeeOther)
	}
}
