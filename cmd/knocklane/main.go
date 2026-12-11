package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"

	"github.com/fenil210/knocklane/internal/wire"
)

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, input io.Reader, output io.Writer) error {
	if len(args) == 0 || (args[0] != "serve" && args[0] != "send") {
		return errors.New("usage: knocklane serve|send -cert node.crt -key node.key -peer peer.crt")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	cert := f.String("cert", "", "local PEM certificate")
	key := f.String("key", "", "local PEM private key")
	peer := f.String("peer", "", "paired peer PEM certificate")
	var endpoint, address, replyTo *string
	if args[0] == "serve" {
		address = f.String("listen", "127.0.0.1:8443", "numeric loopback address and port")
	} else {
		endpoint = f.String("to", "", "peer HTTPS origin")
		replyTo = f.String("reply-to", "", "message ID this replies to")
	}
	if err := f.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if f.NArg() != 0 || *cert == "" || *key == "" || *peer == "" {
		return errors.New("require -cert, -key, and -peer")
	}
	id, err := wire.LoadIdentity(*cert, *key, *peer)
	if err != nil {
		return err
	}
	if args[0] == "send" {
		text, err := io.ReadAll(io.LimitReader(input, wire.MaxText+1))
		if err != nil {
			return err
		}
		m, err := wire.NewMessage(string(text), *replyTo)
		if err != nil {
			return err
		}
		if err := id.Send(context.Background(), *endpoint, m); err != nil {
			return fmt.Errorf("send failed (delivery may be unknown): %w", err)
		}
		_, err = fmt.Fprintln(output, m.ID)
		return err
	}
	host, _, err := net.SplitHostPort(*address)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("this milestone listens on numeric loopback addresses only")
	}
	inbox := make(chan wire.Message, 32)
	server := id.Server(*address, inbox)
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServeTLS("", "") }()
	encoder := json.NewEncoder(output)
	for {
		select {
		case err := <-done:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		case m := <-inbox:
			if err := encoder.Encode(m); err != nil {
				_ = server.Close()
				return err
			}
		}
	}
}
