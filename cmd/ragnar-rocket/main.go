package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/faresbazed/Ragner-Rocket/internal/config"
	"github.com/faresbazed/Ragner-Rocket/internal/desktop"
	"github.com/faresbazed/Ragner-Rocket/internal/engine"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if len(os.Args) == 1 {
		if err := desktop.Run(ctx); err != nil {
			desktop.ShowError(err.Error())
		}
		return
	}
	if err := legacy(ctx); err != nil {
		desktop.ShowError(err.Error())
		os.Exit(1)
	}
}
func legacy(ctx context.Context) error {
	path := flag.String("config", "ragnar-rocket.json", "v0.1 endpoint list")
	address := flag.String("listen", "127.0.0.1:1080", "loopback SOCKS address")
	flag.Parse()
	if flag.Arg(0) == "init" {
		return config.WriteExample(*path)
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	addr, err := net.ResolveTCPAddr("tcp4", *address)
	if err != nil || !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		return errors.New("Use 127.0.0.1:<port> for the local proxy.")
	}
	p := engine.Profile{Mode: "local", Port: addr.Port, Sessions: len(cfg.Sessions)}
	for _, s := range cfg.Sessions {
		p.Endpoints = append(p.Endpoints, s.SOCKS)
	}
	run, err := engine.Start(ctx, p)
	if err != nil {
		return err
	}
	defer run.Close()
	fmt.Println("Ragnar-Rocket SOCKS5 on", *address)
	<-ctx.Done()
	return nil
}
