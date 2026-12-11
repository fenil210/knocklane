// Package wire implements Knocklane's experimental one-to-one message transport.
package wire

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	Path    = "/v0/messages"
	MaxText = 8 << 10
	maxBody = 52 << 10 // Allows JSON escaping of every byte in MaxText.
)

type Message struct {
	ID      string `json:"id"`
	ReplyTo string `json:"reply_to,omitempty"`
	Text    string `json:"text"`
}

func NewMessage(text, replyTo string) (Message, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return Message{}, err
	}
	m := Message{ID: hex.EncodeToString(id), ReplyTo: replyTo, Text: text}
	return m, m.validate()
}

func validID(s string) bool {
	if len(s) != 32 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (m Message) validate() error {
	if !validID(m.ID) || (m.ReplyTo != "" && (!validID(m.ReplyTo) || m.ReplyTo == m.ID)) ||
		!utf8.ValidString(m.Text) || strings.TrimSpace(m.Text) == "" || len(m.Text) > MaxText {
		return errors.New("invalid message ID, reply reference, or text")
	}
	return nil
}

type Identity struct {
	cert  tls.Certificate
	peer  *x509.Certificate
	roots *x509.CertPool
}

// LoadIdentity takes exactly one explicitly paired peer certificate, not a CA bundle.
func LoadIdentity(certPath, keyPath, peerPath string) (Identity, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return Identity{}, err
	}
	data, err := os.ReadFile(peerPath)
	if err != nil {
		return Identity{}, err
	}
	block, rest := pem.Decode(bytes.TrimSpace(data))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return Identity{}, errors.New("peer file must contain exactly one PEM certificate")
	}
	peer, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return Identity{}, err
	}
	if len(cert.Certificate) != 1 || cert.Leaf == nil || cert.Leaf.IsCA || peer.IsCA ||
		bytes.Equal(cert.Leaf.RawSubjectPublicKeyInfo, peer.RawSubjectPublicKeyInfo) {
		return Identity{}, errors.New("local and peer must use distinct end-entity certificates")
	}
	roots := x509.NewCertPool()
	roots.AddCert(peer)
	return Identity{cert: cert, peer: peer, roots: roots}, nil
}

func (i Identity) tlsConfig(server bool) *tls.Config {
	c := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{i.cert},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 || !bytes.Equal(state.PeerCertificates[0].Raw, i.peer.Raw) {
				return errors.New("peer certificate doesn't match pairing")
			}
			return nil
		},
	}
	if server {
		c.ClientAuth = tls.RequireAndVerifyClientCert
		c.ClientCAs = i.roots
		c.SessionTicketsDisabled = true
	} else {
		c.RootCAs = i.roots
	}
	return c
}

// Server hands accepted messages to a caller-controlled sink. The bounded
// admission window limits slow requests without locking unrelated connections.
func (i Identity) Server(addr string, inbox chan<- Message) *http.Server {
	slots := make(chan struct{}, 16)
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+Path, func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		if e := r.Header.Get("Content-Encoding"); e != "" && e != "identity" {
			http.Error(w, "unsupported encoding", http.StatusUnsupportedMediaType)
			return
		}
		typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || typ != "application/json" {
			http.Error(w, "expected application/json", http.StatusUnsupportedMediaType)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		data, err := io.ReadAll(r.Body)
		var oversized *http.MaxBytesError
		if errors.As(err, &oversized) {
			http.Error(w, "message too large", http.StatusRequestEntityTooLarge)
			return
		}
		if err != nil || !utf8.Valid(data) {
			http.Error(w, "invalid message", http.StatusBadRequest)
			return
		}
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		var m Message
		if err := d.Decode(&m); err != nil || d.Decode(new(any)) != io.EOF || m.validate() != nil {
			http.Error(w, "invalid message", http.StatusBadRequest)
			return
		}
		select {
		case inbox <- m:
			w.WriteHeader(http.StatusAccepted)
		default:
			http.Error(w, "inbox full", http.StatusServiceUnavailable)
		}
	})
	return &http.Server{Addr: addr, Handler: mux, TLSConfig: i.tlsConfig(true),
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
		IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8 << 10}
}

func (i Identity) Send(ctx context.Context, base string, message Message) error {
	if err := message.validate(); err != nil {
		return err
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("peer endpoint must be an HTTPS origin")
	}
	u.Path = Path
	body, err := json.Marshal(message)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	t := &http.Transport{TLSClientConfig: i.tlsConfig(false), TLSHandshakeTimeout: 3 * time.Second,
		DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, DisableKeepAlives: true}
	defer t.CloseIdleConnections()
	c := &http.Client{Transport: t, Timeout: 6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusAccepted {
		return fmt.Errorf("peer did not accept message: HTTP %d", res.StatusCode)
	}
	return nil
}
