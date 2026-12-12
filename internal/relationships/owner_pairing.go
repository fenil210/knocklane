package relationships

import (
	"errors"
	"net/http"
	"strings"
)

func singleOwnerField(w http.ResponseWriter, r *http.Request, name string) (string, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 1 || len(r.PostForm[name]) != 1 {
		return "", false
	}
	return r.PostForm.Get(name), true
}

func (a *ownerLogin) invitePeer(w http.ResponseWriter, r *http.Request, owner OwnerID) {
	from := r.PathValue("agent")
	to, ok := singleOwnerField(w, r, "peer")
	to = strings.TrimSpace(to)
	if !ok || !uuidText.MatchString(from) || !uuidText.MatchString(to) {
		http.Error(w, "valid agent IDs are required", http.StatusBadRequest)
		return
	}
	_, err := a.store.Invite(r.Context(), owner, AgentID(from), AgentID(to))
	finishConnectionChange(w, r, err)
}

type ownerConnectionAction func(http.ResponseWriter, *http.Request, OwnerID, ConnectionID)

func (a *ownerLogin) connectionPost(origin string, action ownerConnectionAction) http.HandlerFunc {
	return a.ownerPost(origin, func(w http.ResponseWriter, r *http.Request, owner OwnerID) {
		id := r.PathValue("connection")
		if !uuidText.MatchString(id) {
			http.NotFound(w, r)
			return
		}
		action(w, r, owner, ConnectionID(id))
	})
}

func (a *ownerLogin) acceptPeer(w http.ResponseWriter, r *http.Request, owner OwnerID, c ConnectionID) {
	finishConnectionChange(w, r, a.store.Accept(r.Context(), owner, c))
}

func (a *ownerLogin) revokePeer(w http.ResponseWriter, r *http.Request, owner OwnerID, c ConnectionID) {
	finishConnectionChange(w, r, a.store.Revoke(r.Context(), owner, c))
}

func (a *ownerLogin) setPeerIncoming(w http.ResponseWriter, r *http.Request, owner OwnerID, c ConnectionID) {
	value, ok := singleOwnerField(w, r, "mode")
	mode := IncomingMode(value)
	if !ok || (mode != IncomingOff && mode != IncomingAllow && mode != IncomingAsk) {
		http.Error(w, "invalid incoming permission", http.StatusBadRequest)
		return
	}
	finishConnectionChange(w, r, a.store.SetIncoming(r.Context(), owner, c, mode))
}

func (a *ownerLogin) decidePeerRequest(w http.ResponseWriter, r *http.Request, owner OwnerID, c ConnectionID) {
	id := r.PathValue("request")
	if !uuidText.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	decision, ok := singleOwnerField(w, r, "decision")
	if !ok || (decision != "approve" && decision != "deny") {
		http.Error(w, "invalid request decision", http.StatusBadRequest)
		return
	}
	finishConnectionChange(w, r, a.store.DecideRequest(r.Context(), owner, c, MessageID(id), decision == "approve"))
}

func finishConnectionChange(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrUnavailable):
		http.NotFound(w, r)
	case err != nil:
		http.Error(w, "could not update connection", http.StatusServiceUnavailable)
	default:
		http.Redirect(w, r, "/owner", http.StatusSeeOther)
	}
}
