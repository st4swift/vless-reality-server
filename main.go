package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/xtls/reality"
)

const appVersion = "2.2.7"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "-V", "--version", "version":
			fmt.Printf("vless-server %s (VLESS + REALITY + Vision server)\n", appVersion)
			return
		case "keygen":
			if err := runKeygen(); err != nil {
				log.Fatalf("keygen failed: %v", err)
			}
			return
		case "pubkey":
			if len(os.Args) < 3 {
				log.Fatalf("usage: %s pubkey <private_key>", os.Args[0])
			}
			if err := runPubkey(os.Args[2]); err != nil {
				log.Fatalf("pubkey failed: %v", err)
			}
			return
		case "mldsa65":
			seed := ""
			if len(os.Args) >= 3 {
				seed = os.Args[2]
			}
			if err := runMLDSA65(seed); err != nil {
				log.Fatalf("mldsa65 failed: %v", err)
			}
			return
		case "user":
			if err := runUserCLI(os.Args[2:]); err != nil {
				log.Fatalf("user command failed: %v", err)
			}
			return
		}
	}

	cfgPath := flag.String("c", "config.json", "path to JSON config file")
	flag.Parse()

	rtCfg, err := LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}

	// Probe dest post-handshake record lengths in the background as required by xtls/reality
	// when using reality.Server() directly instead of reality.NewListener().
	log.Printf("probing REALITY dest %s ...", rtCfg.Raw.Dest)
	go reality.DetectPostHandshakeRecordsLens(rtCfg.RealityConfig)

	lc := net.ListenConfig{
		KeepAlive: 30 * time.Second,
	}
	ln, err := lc.Listen(context.Background(), "tcp", rtCfg.Raw.Listen)
	if err != nil {
		log.Fatalf("listen %s failed: %v", rtCfg.Raw.Listen, err)
	}
	log.Printf("VLESS + REALITY + Vision server v%s listening on %s (dest=%s, users=%d, mldsa65=%v, dns=%s)",
		appVersion, rtCfg.Raw.Listen, rtCfg.Raw.Dest, len(rtCfg.AllowedUsers), rtCfg.RealityConfig.Mldsa65Key != nil, rtCfg.DomainStrategy)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		log.Println("shutting down listener...")
		_ = ln.Close()
	}()

	for {
		rawConn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				log.Printf("accept error: %v", err)
				continue
			}
		}

		go handleClient(ctx, rawConn, rtCfg)
	}
}

func handleClient(parentCtx context.Context, rawConn net.Conn, cfg *RuntimeConfig) {
	// Always close the underlying raw TCP connection when done.
	// Note: if Vision switches to direct copy, we intentionally do NOT call
	// realityConn.Close() so no outer TLS close_notify leaks into the inner stream.
	defer rawConn.Close()

	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	hsCtx, cancel := context.WithTimeout(parentCtx, 15*time.Second)
	realityConn, err := reality.Server(hsCtx, rawConn, cfg.RealityConfig)
	cancel()
	if err != nil {
		if cfg.Debug {
			log.Printf("[reality] %s fallback/handshake ended: %v", rawConn.RemoteAddr(), err)
		}
		return
	}

	_ = realityConn.SetDeadline(time.Time{})

	if err := handleVLESS(parentCtx, realityConn, rawConn, cfg); err != nil && cfg.Debug {
		log.Printf("[vless] %s session ended: %v", rawConn.RemoteAddr(), err)
	}
}
