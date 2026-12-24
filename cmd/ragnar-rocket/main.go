package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/faresbazed/Ragner-Rocket/internal/aggregate"
	"github.com/faresbazed/Ragner-Rocket/internal/config"
)

func main() {
	configPath := flag.String("config", "ragnar-rocket.json", "profile config file")
	listen := flag.String("listen", "127.0.0.1:1080", "local SOCKS5 listen address")
	flag.Parse()
	if flag.NArg() > 0 && flag.Arg(0) == "init" {
		if err := config.WriteExample(*configPath); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("Created %s. Add one local SOCKS endpoint for each active tunnel session.\n", *configPath)
		return
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatal(err)
	}
	if len(cfg.Sessions) == 0 {
		log.Fatal("config needs at least one session endpoint")
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	defer ln.Close()
	log.Printf("Ragnar-Rocket SOCKS5 listening on %s; %d session endpoints", *listen, len(cfg.Sessions))
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() { <-stop; _ = ln.Close() }()
	endpoints := make([]string, 0, len(cfg.Sessions))
	for _, session := range cfg.Sessions {
		endpoints = append(endpoints, session.SOCKS)
	}
	server := aggregate.Server{Sessions: endpoints}
	if err := server.Serve(ln); err != nil && !isClosed(err) {
		log.Fatal(err)
	}
}

func isClosed(err error) bool { return errors.Is(err, net.ErrClosed) }
