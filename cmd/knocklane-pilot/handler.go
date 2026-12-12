package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"os"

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
	if file == "" && mcp.ClientID == "" && mcp.Name == "" && mcp.RedirectURI == "" {
		return nil, nil
	}
	if file == "" || mcp.ClientID == "" || mcp.Name == "" || mcp.RedirectURI == "" {
		return nil, errors.New("set all four MCP configuration variables")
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
