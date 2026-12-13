package relationships

import (
	"bytes"
	"context"
	_ "embed"
	"html/template"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"
)

//go:embed owner_agents.html
var ownerAgentsHTML string

var ownerAgents = template.Must(template.Must(template.New("agents").Parse(pilotShellHTML)).Parse(ownerAgentsHTML))

const ownerAgentPageSize = 50

type ownerAgent struct {
	ID    AgentID
	Label string
}

func (a *ownerLogin) showAgents(w http.ResponseWriter, r *http.Request, mode consoleMode) {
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
	agents, next, err := a.store.ownerAgentPage(r.Context(), owner, after)
	if err != nil {
		http.Error(w, "could not load agents", http.StatusServiceUnavailable)
		return
	}
	type agentEntry struct {
		ownerAgent
		Apps []string
	}
	list := make([]agentEntry, len(agents))
	for i, agent := range agents {
		list[i].ownerAgent = agent
	}
	if mode.hasMCP() && len(list) > 0 {
		linked, err := a.linkedApps(r.Context(), owner, after, list[len(list)-1].Label)
		if err != nil {
			http.Error(w, "could not load linked apps", http.StatusServiceUnavailable)
			return
		}
		for i := range list {
			list[i].Apps = linked[list[i].ID]
		}
	}
	page := struct {
		Agents            []agentEntry
		NextAfter         string
		LegacyCredentials bool
		MCPConfigured     bool
		Nav               []workspaceLink
	}{list, next, mode.hasLegacyCredentials(), mode.hasMCP(), mode.workspaceNav("/owner/agents")}
	var output bytes.Buffer
	if err := ownerAgents.Execute(&output, page); err != nil {
		http.Error(w, "could not render agents", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(output.Bytes())
}

// linkedApps shows a verified installation, not a guess from the agent label.
// Only the owner can see the clients linked to their own agent.
func (a *ownerLogin) linkedApps(ctx context.Context, owner OwnerID, after, through string) (map[AgentID][]string, error) {
	rows, err := a.store.db.QueryContext(ctx, `
		SELECT DISTINCT a.id, g.client_id
		FROM agents a JOIN mcp_read_grants g ON g.agent_id = a.id
		WHERE a.owner_id = $1 AND ($2 = '' OR a.label > $2) AND a.label <= $3
		  AND g.revoked_at IS NULL AND g.refresh_expires_at > statement_timestamp()
		ORDER BY a.id, g.client_id
	`, owner, after, through)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := make(map[AgentID][]string)
	for rows.Next() {
		var agent AgentID
		var clientID string
		if err := rows.Scan(&agent, &clientID); err != nil {
			return nil, err
		}
		if registration, ok := a.mcpClients[clientID]; ok {
			apps[agent] = append(apps[agent], registration.name)
		}
	}
	return apps, rows.Err()
}

func (s Store) ownerAgentPage(ctx context.Context, owner OwnerID, after string) ([]ownerAgent, string, error) {
	rows, err := s.db.QueryContext(ctx, `
	 SELECT id,label FROM agents WHERE owner_id=$1 AND ($2='' OR label>$2)
	 ORDER BY label LIMIT $3`, owner, after, ownerAgentPageSize+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var agents []ownerAgent
	var next string
	for rows.Next() {
		var agent ownerAgent
		if err = rows.Scan(&agent.ID, &agent.Label); err != nil {
			return nil, "", err
		}
		if len(agents) == ownerAgentPageSize {
			next = agents[len(agents)-1].Label
			break
		}
		agents = append(agents, agent)
	}
	return agents, next, rows.Err()
}

func (a *ownerLogin) registerAgent(w http.ResponseWriter, r *http.Request, owner OwnerID) {
	a.registerAgentAndReturn(w, r, owner, "/owner/agents")
}

func (a *ownerLogin) registerInvitationAgent(w http.ResponseWriter, r *http.Request, owner OwnerID) {
	a.registerAgentAndReturn(w, r, owner, browserPairingPath)
}

func (a *ownerLogin) registerAgentAndReturn(w http.ResponseWriter, r *http.Request, owner OwnerID, next string) {
	raw, ok := singleOwnerField(w, r, "label")
	if !ok {
		http.Error(w, "invalid agent form", http.StatusBadRequest)
		return
	}
	label := strings.TrimSpace(raw)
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
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func validAgentLabel(label string) bool {
	return label != "" && utf8.ValidString(label) && utf8.RuneCountInString(label) <= 64 &&
		strings.IndexFunc(label, unicode.IsControl) == -1
}
