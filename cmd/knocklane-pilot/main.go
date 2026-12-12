// Command knocklane-pilot runs the loopback pilot or the invited browser site.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fenil210/knocklane/internal/relationships"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	addr := os.Getenv("KNOCKLANE_PILOT_ADDR")
	if addr == "" {
		addr = "127.0.0.1:9443"
	}
	origin := os.Getenv("KNOCKLANE_BROWSER_ORIGIN")
	certHost := "127.0.0.1"
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Hostname() == "" {
			return errors.New("invalid browser pilot origin")
		}
		certHost = u.Hostname()
	}
	cert, key := os.Getenv("KNOCKLANE_PILOT_CERT"), os.Getenv("KNOCKLANE_PILOT_KEY")
	dsn := os.Getenv("KNOCKLANE_PILOT_DATABASE_URL")
	if dsn == "" || cert == "" || key == "" {
		return errors.New("set the pilot database URL and TLS certificate/key files")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return errors.New("could not load the pilot TLS certificate and key")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.VerifyHostname(certHost) != nil {
		return errors.New("the pilot TLS certificate must cover the configured hostname")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return errors.New("invalid pilot database configuration")
	}
	defer db.Close()
	db.SetMaxOpenConns(8)
	startup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(startup); err != nil {
		return errors.New("could not connect to the pilot database")
	}
	var handler http.Handler
	store := relationships.New(db)
	if origin == "" {
		handler, err = pilotHandler(startup, store, addr)
	} else {
		handler, err = store.BrowserPilotHandler(startup, origin,
			os.Getenv("KNOCKLANE_PILOT_OIDC_CLIENT_ID"), os.Getenv("KNOCKLANE_PILOT_OIDC_CLIENT_SECRET"))
	}
	if err != nil {
		return err
	}
	cancel()

	listener, err := net.Listen("tcp4", addr)
	if err != nil {
		return err
	}
	defer listener.Close()
	server := &http.Server{
		Handler:           http.TimeoutHandler(handler, 15*time.Second, "pilot request timed out"),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	log.Printf("Knocklane pilot listening at https://%s", addr)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		drain, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := server.Shutdown(drain); err != nil {
			return err
		}
		return nil
	}
}
