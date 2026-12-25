package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/faresbazed/Ragner-Rocket/internal/desktop"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := desktop.Run(ctx); err != nil {
		desktop.ShowError(err.Error())
	}
}
