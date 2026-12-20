// Package sqlitesafe provides bounded, read-safe SQLite access for endpoint
// stores that may be live, large, or using WAL mode.
//
// Small/medium databases are opened via SQLite's online backup API into a
// private 0700/0600 snapshot directory, giving a consistent read of committed
// WAL frames without touching the application's database. Large databases
// (over MaxSnapshotBytes) are opened directly read-only with a busy timeout
// to avoid copying multi-gigabyte stores; callers should keep their queries
// keyed/bounded. Symlinks and non-regular paths are refused.
package sqlitesafe

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"modernc.org/sqlite"
)

// Options bounds snapshot size, timeout, and temp location.
type Options struct {
	// BusyTimeoutMS is the SQLite busy timeout in milliseconds (default 2000).
	BusyTimeoutMS int
	// MaxSnapshotBytes caps the total source size eligible for an online
	// backup snapshot (default 256 MiB). Larger stores are opened read-only.
	MaxSnapshotBytes int64
	// TempRoot optionally overrides os.TempDir() for private snapshots.
	TempRoot string
}

// DefaultOptions returns the production-safe defaults.
func DefaultOptions() Options {
	return Options{
		BusyTimeoutMS:    2000,
		MaxSnapshotBytes: 256 * 1024 * 1024,
	}
}

// Open opens a SQLite store safely. The returned cleanup closes the database
// and removes any private snapshot directory; callers must defer it.
func Open(path string, opts Options) (*sql.DB, func(), error) {
	if opts.BusyTimeoutMS <= 0 {
		opts.BusyTimeoutMS = 2000
	}
	if opts.MaxSnapshotBytes <= 0 {
		opts.MaxSnapshotBytes = 256 * 1024 * 1024
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, fmt.Errorf("sqlite: stat: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("sqlite: path must be a regular file")
	}
	if info.Size() <= 0 {
		return nil, nil, fmt.Errorf("sqlite: empty or unreadable database")
	}

	sourceBytes := info.Size()
	for _, suffix := range []string{"-wal", "-shm"} {
		if side, err := os.Lstat(path + suffix); err == nil {
			if !side.Mode().IsRegular() || side.Mode()&os.ModeSymlink != 0 {
				return nil, nil, fmt.Errorf("sqlite: %s sidecar must be a regular file", suffix)
			}
			sourceBytes += side.Size()
		} else if !os.IsNotExist(err) {
			return nil, nil, fmt.Errorf("sqlite: stat sidecar: %w", err)
		}
	}

	if sourceBytes <= opts.MaxSnapshotBytes {
		return openSnapshot(path, opts)
	}
	return openDirect(path, opts)
}

func dsn(path string, opts Options) string {
	return fmt.Sprintf("file:%s?mode=ro&_pragma=busy_timeout(%d)&_pragma=query_only(1)", path, opts.BusyTimeoutMS)
}

func openDirect(path string, opts Options) (*sql.DB, func(), error) {
	db, err := sql.Open("sqlite", dsn(path, opts))
	if err != nil {
		return nil, nil, fmt.Errorf("sqlite: open: %w", err)
	}
	// Exercise the connection once so permission/WAL errors fail closed here.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, nil, fmt.Errorf("sqlite: open: %w", err)
	}
	return db, func() { _ = db.Close() }, nil
}

type backuper interface {
	NewBackup(dstURI string) (*sqlite.Backup, error)
}

func openSnapshot(path string, opts Options) (*sql.DB, func(), error) {
	src, err := sql.Open("sqlite", dsn(path, opts))
	if err != nil {
		return nil, nil, fmt.Errorf("sqlite: open source: %w", err)
	}
	src.SetMaxOpenConns(1)
	tmpDir, err := os.MkdirTemp(opts.TempRoot, "aperture-sqlite-*")
	if err != nil {
		_ = src.Close()
		return nil, nil, fmt.Errorf("sqlite: snapshot dir: %w", err)
	}
	_ = os.Chmod(tmpDir, 0o700)
	cleanupTmp := func() { _ = os.RemoveAll(tmpDir) }
	snapshotPath := filepath.Join(tmpDir, "snapshot.db")

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := src.Conn(ctx)
	if err != nil {
		_ = src.Close()
		cleanupTmp()
		return nil, nil, fmt.Errorf("sqlite: snapshot connection: %w", err)
	}
	backupErr := conn.Raw(func(driverConn any) error {
		b, ok := driverConn.(backuper)
		if !ok {
			return fmt.Errorf("driver does not support online backup")
		}
		backup, err := b.NewBackup(snapshotPath)
		if err != nil {
			return err
		}
		for {
			more, err := backup.Step(-1)
			if err != nil {
				_ = backup.Finish()
				return err
			}
			if !more {
				break
			}
		}
		// Finish releases the backup and closes the destination connection,
		// which matters on Windows where an open handle blocks temp cleanup.
		return backup.Finish()
	})
	_ = conn.Close()
	_ = src.Close()
	if backupErr != nil {
		cleanupTmp()
		return nil, nil, fmt.Errorf("sqlite: snapshot backup: %w", backupErr)
	}
	snapInfo, err := os.Stat(snapshotPath)
	if err != nil {
		cleanupTmp()
		return nil, nil, fmt.Errorf("sqlite: snapshot stat: %w", err)
	}
	if snapInfo.Size() <= 0 || snapInfo.Size() > opts.MaxSnapshotBytes {
		cleanupTmp()
		return nil, nil, fmt.Errorf("sqlite: snapshot exceeds %d-byte bound", opts.MaxSnapshotBytes)
	}
	_ = os.Chmod(snapshotPath, 0o600)
	db, err := sql.Open("sqlite", dsn(snapshotPath, opts))
	if err != nil {
		cleanupTmp()
		return nil, nil, fmt.Errorf("sqlite: open snapshot: %w", err)
	}
	pingCtx, pingCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer pingCancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		cleanupTmp()
		return nil, nil, fmt.Errorf("sqlite: open snapshot: %w", err)
	}
	return db, func() {
		_ = db.Close()
		cleanupTmp()
	}, nil
}
