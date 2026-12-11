package relationships

import (
	"bytes"
	_ "embed"
	"html/template"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

//go:embed owner_agents.html
var ownerAgentsHTML string

var ownerAgents = template.Must(template.New("agents").Parse(ownerAgentsHTML))

const ownerAgentPageSize = 50

type ownerAgent struct {
	ID    AgentID
	Label string
}

func (a *ownerLogin) showAgents(w http.ResponseWriter, r *http.Request) {
	owner, err := a.session(r)
	if err != nil {
		http.Redirect(w, r, "/owner/login", http.StatusSeeOther)
		return
	}
	after := r.URL.Query().Get("after")
	if after != "" && !validAgentLabel(after) {
		http.Error(w, "invalid agent cursor", http.StatusBadRequest)
		return
	}
	rows, err := a.store.db.QueryContext(r.Context(), `
		SELECT id, label FROM agents
		WHERE owner_id = $1 AND ($2 = '' OR label > $2)
		ORDER BY label LIMIT $3
	`, owner, after, ownerAgentPageSize+1)
	if err != nil {
		http.Error(w, "could not load agents", http.StatusServiceUnavailable)
		return
	}
	defer rows.Close()
	var page struct {
		Agents    []ownerAgent
		NextAfter string
	}
	for rows.Next() {
		var agent ownerAgent
		if err := rows.Scan(&agent.ID, &agent.Label); err != nil {
			http.Error(w, "could not load agents", http.StatusServiceUnavailable)
			return
		}
		if len(page.Agents) == ownerAgentPageSize {
			page.NextAfter = page.Agents[ownerAgentPageSize-1].Label
			break
		}
		page.Agents = append(page.Agents, agent)
	}
	if rows.Err() != nil {
		http.Error(w, "could not load agents", http.StatusServiceUnavailable)
		return
	}
	var output bytes.Buffer
	if err := ownerAgents.Execute(&output, page); err != nil {
		http.Error(w, "could not render agents", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(output.Bytes())
}

func (a *ownerLogin) registerAgent(w http.ResponseWriter, r *http.Request, owner OwnerID) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 1 || len(r.PostForm["label"]) != 1 {
		http.Error(w, "invalid agent form", http.StatusBadRequest)
		return
	}
	label := strings.TrimSpace(r.PostForm.Get("label"))
	if !validAgentLabel(label) {
		http.Error(w, "enter an agent name with 1 to 64 characters", http.StatusBadRequest)
		return
	}
	// The label is unique within this owner's agents; retrying the form reuses it.
	if _, err := a.store.db.ExecContext(r.Context(), `
		INSERT INTO agents (owner_id, label) VALUES ($1, $2)
		ON CONFLICT (owner_id, label) DO NOTHING
	`, owner, label); err != nil {
		http.Error(w, "could not register agent", http.StatusServiceUnavailable)
		return
	}
	http.Redirect(w, r, "/owner/agents", http.StatusSeeOther)
}

func validAgentLabel(label string) bool {
	return label != "" && utf8.ValidString(label) && utf8.RuneCountInString(label) <= 64 &&
		strings.IndexFunc(label, unicode.IsControl) == -1
}
