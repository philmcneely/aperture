package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/aperture-security/aperture/sensor/push"
	"github.com/aperture-security/aperture/sensor/ship"
	"github.com/aperture-security/aperture/sensor/sources"
	"github.com/aperture-security/aperture/sensor/state"
)

func cmdShip(args []string) error {
	fs := flag.NewFlagSet("ship", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "show pending spool without sending")
	maxAttempts := fs.Int("max-attempts", ship.DefaultMaxAttempts, "attempts per batch before deferring")
	ignoreBackoff := fs.Bool("ignore-backoff", false, "ignore persisted retry backoff")
	jsonOut := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *maxAttempts < 1 {
		return fmt.Errorf("ship: --max-attempts must be positive")
	}
	spoolDir := filepath.Join(stateDir(), "spool")
	sp, err := ship.OpenSpool(spoolDir, ship.SpoolOptions{})
	if err != nil {
		return err
	}
	if *dryRun {
		count, bytes, err := sp.Stats()
		if err != nil {
			return err
		}
		out := struct {
			DryRun          bool   `json:"dryRun"`
			PendingSegments int    `json:"pendingSegments"`
			PendingBytes    int64  `json:"pendingBytes"`
			SpoolDir        string `json:"spoolDir"`
		}{DryRun: true, PendingSegments: count, PendingBytes: bytes, SpoolDir: spoolDir}
		if *jsonOut {
			return emitJSON(out)
		}
		fmt.Printf("dry-run: %d pending spool segment(s), %d bytes (%s) — nothing sent\n", count, bytes, spoolDir)
		return nil
	}
	count, _, err := sp.Stats()
	if err != nil {
		return err
	}
	if count == 0 {
		if *jsonOut {
			return emitJSON(ship.Result{})
		}
		fmt.Println("shipped: 0 batch(es) acked, 0 session(s); spool empty")
		return nil
	}
	st, err := state.Open(stateDir())
	if err != nil {
		return err
	}
	defer st.Close()
	pub, err := push.DecodePublicKey(os.Getenv("APERTURE_INGEST_PUBLIC_KEY"))
	if err != nil {
		return fmt.Errorf("APERTURE_INGEST_PUBLIC_KEY: %w", err)
	}
	client, err := push.NewClient(push.Config{
		ServerURL: os.Getenv("APERTURE_SERVER_URL"),
		Token:     os.Getenv("APERTURE_TOKEN"),
		PublicKey: pub,
	})
	if err != nil {
		return err
	}
	shipper := &ship.Shipper{Spool: sp, State: st, Client: client}
	start := time.Now()
	result, shipErr := shipper.Ship(context.Background(), ship.Options{
		MaxAttempts:   *maxAttempts,
		IgnoreBackoff: *ignoreBackoff,
	})
	if *jsonOut {
		if err := emitJSON(result); err != nil {
			return err
		}
	} else {
		fmt.Printf("shipped: %d batch(es) acked, %d session(s), %d segment(s) completed, %d pending (%d bytes)\n",
			result.BatchesAcked, result.SessionsShipped, result.SegmentsCompleted,
			result.PendingSegments, result.PendingBytes)
	}
	if shipErr != nil {
		return shipErr
	}
	if result.BatchesAcked > 0 {
		attr := sources.LocalAttribution("sensor")
		ck := push.NewCheckin(attr.MachineID, attr.Hostname, attr.UserEmail, 30)
		ck.BatchesAcked = result.BatchesAcked
		ck.SessionsShipped = result.SessionsShipped
		ck.DurationMS = time.Since(start).Milliseconds()
		if err := client.SendCheckin(ck); err != nil {
			fmt.Fprintln(os.Stderr, "warning: checkin failed:", err)
		}
	}
	return nil
}
