package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"

	"github.com/aperture-security/aperture/sensor/localauth"
	"github.com/aperture-security/aperture/sensor/otlp"
)

func cmdCollect(args []string) error {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	bind := fs.String("bind", "127.0.0.1", "loopback bind address (127.0.0.1|localhost|::1)")
	port := fs.Int("port", 4318, "loopback OTLP/HTTP port")
	home, _ := os.UserHomeDir()
	tokenFile := fs.String("token-file", otlp.ResolveTokenFile(home), "OTLP bearer token file (mode 0600)")
	spoolDir := fs.String("spool-dir", filepath.Join(stateDir(), "spool"), "private NDJSON spool directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *port < 1 || *port > 65535 {
		return fmt.Errorf("collect: --port must be 1..65535")
	}
	addr := net.JoinHostPort(*bind, strconv.Itoa(*port))
	if err := otlp.ValidateLoopbackAddr(addr); err != nil {
		return fmt.Errorf("collect: %w", err)
	}
	if _, err := localauth.Ensure(*tokenFile); err != nil {
		return err
	}
	col, err := otlp.NewCollector(otlp.Options{
		TokenFile: *tokenFile,
		SpoolDir:  *spoolDir,
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Printf("OTLP/HTTP logs collector: http://%s/v1/logs (loopback only)\n", addr)
	fmt.Printf("  auth: Authorization: Bearer <token from %s>\n", *tokenFile)
	fmt.Printf("  spool: %s (run `aperture-sensor ship` to seal + ship)\n", *spoolDir)
	return col.Serve(ctx, addr)
}
