package main

import (
	"context"
	"log"
	"os"

	"github.com/fenil210/knocklane/internal/pilotmcp"
)

func main() {
	addr := os.Getenv("KNOCKLANE_PILOT_ADDR")
	if addr == "" {
		addr = "127.0.0.1:9443"
	}
	if err := pilotmcp.Run(context.Background(), addr, os.Getenv("KNOCKLANE_MCP_CA"), os.Getenv("KNOCKLANE_MCP_TOKEN_FILE")); err != nil {
		log.Fatal(err)
	}
}
