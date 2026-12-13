package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/fenil210/knocklane/internal/relationships"
)

func pilotHandler(ctx context.Context, store relationships.Store, addr, origin string) (http.Handler, error) {
	issuer, id, secret := os.Getenv("KNOCKLANE_PILOT_OIDC_ISSUER"), os.Getenv("KNOCKLANE_PILOT_OIDC_CLIENT_ID"), os.Getenv("KNOCKLANE_PILOT_OIDC_CLIENT_SECRET")
	mcp, err := configureMCPClient()
	if err != nil {
		return nil, err
	}
	if origin != "" {
		return store.BrowserPilotHandler(ctx, origin, id, secret, mcp)
	}
	if mcp != nil {
		return store.LocalMCPPilotHandler(ctx, addr, issuer, id, secret, nil, *mcp)
	}
	return store.LocalPilotHandler(ctx, addr, issuer, id, secret, nil)
}

func configureMCPClient() (*relationships.MCPClientConfig, error) {
	mcp := relationships.MCPClientConfig{
		ClientID: os.Getenv("KNOCKLANE_PILOT_MCP_CLIENT_ID"), Name: os.Getenv("KNOCKLANE_PILOT_MCP_CLIENT_NAME"),
		RedirectURI: os.Getenv("KNOCKLANE_PILOT_MCP_REDIRECT_URI"),
	}
	file := os.Getenv("KNOCKLANE_PILOT_MCP_KEY")
	extra := os.Getenv("KNOCKLANE_PILOT_MCP_ADDITIONAL_CLIENTS")
	if file == "" && mcp.ClientID == "" && mcp.Name == "" && mcp.RedirectURI == "" && extra == "" {
		return nil, nil
	}
	if file == "" || mcp.ClientID == "" || mcp.Name == "" || mcp.RedirectURI == "" {
		return nil, errors.New("set all four MCP configuration variables")
	}
	if extra != "" {
		const msg = "KNOCKLANE_PILOT_MCP_ADDITIONAL_CLIENTS must be a JSON array of public client registrations"
		if len(extra) > 16384 || !strings.HasPrefix(strings.TrimSpace(extra), "[") {
			return nil, errors.New(msg)
		}
		decoder := json.NewDecoder(strings.NewReader(extra))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&mcp.AdditionalClients); err != nil || decoder.Decode(new(any)) != io.EOF {
			return nil, errors.New(msg)
		}
	}
	key, err := readMCPSigningKey(file)
	if err != nil {
		return nil, err
	}
	mcp.SigningKey = key
	return &mcp, nil
}

func readMCPSigningKey(path string) (ed25519.PrivateKey, error) {
	invalid := errors.New("expected an Ed25519 PKCS#8 PEM key in a private regular file")
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, invalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(data) > 8192 {
		return nil, invalid
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return nil, invalid
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return nil, invalid
	}
	return key, nil
}
