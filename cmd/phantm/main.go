package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/kashif821/phantm/internal/cli"
)

var version = ""

func main() {
	if version != "" {
		cli.Version = version
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
