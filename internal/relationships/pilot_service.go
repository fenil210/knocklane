package relationships

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strconv"
)

func (s Store) localOwnerLogin(ctx context.Context, addr, issuer, clientID, secret string, client *http.Client) (*ownerLogin, error) {
	host, port, err := net.SplitHostPort(addr)
	n, parseErr := strconv.ParseUint(port, 10, 16)
	if err != nil || host != "127.0.0.1" || parseErr != nil || n == 0 || strconv.FormatUint(n, 10) != port {
		return nil, errors.New("pilot requires a literal IPv4 loopback address with a fixed port")
	}
	return newOwnerLogin(ctx, s, issuer, clientID, secret, "https://"+addr+ownerCallbackPath, client)
}

// LocalPilotHandler joins the owner and connector routes for a loopback TLS
// listener. They keep separate credentials and do not share session state.
func (s Store) LocalPilotHandler(ctx context.Context, addr, issuer, clientID, secret string, client *http.Client) (http.Handler, error) {
	login, err := s.localOwnerLogin(ctx, addr, issuer, clientID, secret, client)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	console := login.console(consoleLocal)
	mux.Handle("/owner", console)
	mux.Handle("/owner/", console)
	mux.Handle("/pilot/v1/", s.pilotHandler())
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Host != addr {
			http.Error(w, "unexpected pilot origin", http.StatusMisdirectedRequest)
			return
		}
		mux.ServeHTTP(w, r)
	}), nil
}
