package relationships

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
)

const pilotMessages = "/pilot/v1/connections/{connection}/messages"

var uuidText = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)

// pilotHandler is an internal text-only test surface. It is intentionally not
// mounted by any executable, and must not handle real accounts or payloads.
func (s Store) pilotHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /pilot/v1/inbox", s.getPilotInbox)
	mux.HandleFunc("POST "+pilotMessages, s.postPilotMessage)
	mux.HandleFunc("GET "+pilotMessages+"/{message}", s.getPilotMessage)
	mux.HandleFunc("POST "+pilotMessages+"/{message}/reply", s.postPilotReply)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}

func (s Store) postPilotMessage(w http.ResponseWriter, r *http.Request) {
	token, ok := pilotToken(r)
	if !ok {
		pilotError(w, ErrInvalidCredential)
		return
	}
	connection := r.PathValue("connection")
	if !uuidText.MatchString(connection) {
		http.Error(w, "invalid connection", http.StatusBadRequest)
		return
	}
	var input struct {
		Recipient string `json:"recipient_id"`
		Key       string `json:"request_id"`
		Text      string `json:"text"`
	}
	if !readPilotInput(w, r, &input) {
		return
	}
	if !uuidText.MatchString(input.Recipient) || !uuidText.MatchString(input.Key) {
		http.Error(w, "invalid message", http.StatusBadRequest)
		return
	}
	id, err := s.AdmitFromConnector(r.Context(), token, ConnectionID(connection), AgentID(input.Recipient), input.Key, input.Text)
	if err != nil {
		pilotError(w, err)
		return
	}
	pilotJSON(w, http.StatusAccepted, map[string]MessageID{"message_id": id})
}

func (s Store) postPilotReply(w http.ResponseWriter, r *http.Request) {
	token, ok := pilotToken(r)
	if !ok {
		pilotError(w, ErrInvalidCredential)
		return
	}
	connection, parent := r.PathValue("connection"), r.PathValue("message")
	if !uuidText.MatchString(connection) || !uuidText.MatchString(parent) {
		http.Error(w, "invalid message reference", http.StatusBadRequest)
		return
	}
	var input struct {
		Key  string `json:"request_id"`
		Text string `json:"text"`
	}
	if !readPilotInput(w, r, &input) {
		return
	}
	if !uuidText.MatchString(input.Key) {
		http.Error(w, "invalid message", http.StatusBadRequest)
		return
	}
	id, err := s.replyFromConnector(r.Context(), token, ConnectionID(connection), MessageID(parent), input.Key, input.Text)
	if err != nil {
		pilotError(w, err)
		return
	}
	pilotJSON(w, http.StatusAccepted, map[string]MessageID{"message_id": id})
}

func readPilotInput(w http.ResponseWriter, r *http.Request, input any) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 100<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(input); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "message too large", http.StatusRequestEntityTooLarge)
			return false
		}
		http.Error(w, "invalid message", http.StatusBadRequest)
		return false
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		http.Error(w, "invalid message", http.StatusBadRequest)
		return false
	}
	return true
}

func (s Store) getPilotMessage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token, ok := pilotToken(r)
	if !ok {
		pilotError(w, ErrInvalidCredential)
		return
	}
	connection, message := r.PathValue("connection"), r.PathValue("message")
	if !uuidText.MatchString(connection) || !uuidText.MatchString(message) {
		http.Error(w, "invalid message reference", http.StatusBadRequest)
		return
	}
	body, err := s.ReleaseToConnector(r.Context(), token, ConnectionID(connection), MessageID(message))
	if err != nil {
		pilotError(w, err)
		return
	}
	pilotJSON(w, http.StatusOK, map[string]string{"text": body})
}

func (s Store) getPilotInbox(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token, ok := pilotToken(r)
	if !ok {
		pilotError(w, ErrInvalidCredential)
		return
	}
	after := r.URL.Query().Get("after")
	if after != "" && !uuidText.MatchString(after) {
		http.Error(w, "invalid inbox cursor", http.StatusBadRequest)
		return
	}
	page, err := s.connectorInbox(r.Context(), token, MessageID(after))
	if err != nil {
		pilotError(w, err)
		return
	}
	pilotJSON(w, http.StatusOK, page)
}

func pilotToken(r *http.Request) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	return token, ok && strings.EqualFold(scheme, "Bearer") && len(token) == 43
}

func pilotError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalidCredential):
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "invalid credential", http.StatusUnauthorized)
	case errors.Is(err, ErrUnavailable):
		http.Error(w, "not found", http.StatusNotFound)
	case errors.Is(err, ErrInvalidMessage):
		http.Error(w, "invalid message", http.StatusBadRequest)
	case errors.Is(err, ErrRequestConflict):
		http.Error(w, "request conflict", http.StatusConflict)
	default:
		http.Error(w, "request failed", http.StatusInternalServerError)
	}
}

func pilotJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
