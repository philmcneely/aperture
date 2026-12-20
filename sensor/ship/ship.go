package ship

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/aperture-security/aperture/sensor/push"
	"github.com/aperture-security/aperture/sensor/state"
)

const (
	DefaultMaxSessionsPerBatch       = 100
	DefaultMaxBatchBytes       int64 = 8 * 1024 * 1024
	DefaultMaxAttempts               = 3
	DefaultBaseBackoff               = 500 * time.Millisecond
	DefaultMaxBackoff                = 30 * time.Second
)

// Shipper drains a Spool through the existing sealed ingest client,
// checkpointing acknowledged byte offsets in SQLite.
type Shipper struct {
	Spool  *Spool
	State  *state.DB
	Client *push.Client
}

// Options controls batching and retry behavior. Zero values use defaults.
type Options struct {
	MaxSessionsPerBatch int
	MaxBatchBytes       int64
	MaxAttempts         int
	BaseBackoff         time.Duration
	MaxBackoff          time.Duration
	IgnoreBackoff       bool
	Now                 func() time.Time
	Sleep               func(context.Context, time.Duration) error
	randIntn            func(int64) int64
}

// Result summarizes one ship invocation.
type Result struct {
	SegmentsScanned   int   `json:"segmentsScanned"`
	SegmentsCompleted int   `json:"segmentsCompleted"`
	BatchesAcked      int   `json:"batchesAcked"`
	SessionsShipped   int   `json:"sessionsShipped"`
	SegmentsDeferred  int   `json:"segmentsDeferred"`
	PendingSegments   int   `json:"pendingSegments"`
	PendingBytes      int64 `json:"pendingBytes"`
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func cryptoJitter(n int64) int64 {
	if n <= 1 {
		return 0
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0
	}
	return int64(binary.BigEndian.Uint64(b[:]) % uint64(n))
}

func backoffDelay(attempt int, base, max time.Duration, randIntn func(int64) int64) time.Duration {
	if base <= 0 {
		base = DefaultBaseBackoff
	}
	if max <= 0 {
		max = DefaultMaxBackoff
	}
	if max < base {
		max = base
	}
	if attempt < 1 {
		attempt = 1
	}
	d := base
	for i := 1; i < attempt; i++ {
		if d >= max/2 {
			d = max
			break
		}
		d *= 2
	}
	if d > max {
		d = max
	}
	if d <= 0 {
		return 0
	}
	if randIntn == nil {
		randIntn = cryptoJitter
	}
	half := d / 2
	if half <= 0 {
		return d
	}
	jitter := randIntn(int64(half) + 1)
	if jitter < 0 {
		jitter = 0
	}
	if jitter > int64(half) {
		jitter = int64(half)
	}
	return half + time.Duration(jitter)
}

// Ship drains due spool segments in oldest-first order. Each segment is sent
// in bounded batches; offsets are checkpointed only after server ACK.
// Replayed batches use deterministic batch IDs so existing server dedup makes
// crash/replay handling at-least-once without duplicate findings.
func (s *Shipper) Ship(ctx context.Context, opts Options) (res Result, err error) {
	if s == nil || s.Spool == nil || s.State == nil || s.Client == nil {
		return res, fmt.Errorf("ship: spool, state, and ingest client are required")
	}
	if opts.MaxSessionsPerBatch == 0 {
		opts.MaxSessionsPerBatch = DefaultMaxSessionsPerBatch
	}
	if opts.MaxSessionsPerBatch < 1 || opts.MaxSessionsPerBatch > 500 {
		return res, fmt.Errorf("ship: max sessions per batch must be 1..500")
	}
	if opts.MaxBatchBytes == 0 {
		opts.MaxBatchBytes = DefaultMaxBatchBytes
	}
	if opts.MaxBatchBytes < 1 {
		return res, fmt.Errorf("ship: max batch bytes must be positive")
	}
	if opts.MaxAttempts == 0 {
		opts.MaxAttempts = DefaultMaxAttempts
	}
	if opts.MaxAttempts < 1 {
		return res, fmt.Errorf("ship: max attempts must be positive")
	}
	if opts.BaseBackoff == 0 {
		opts.BaseBackoff = DefaultBaseBackoff
	}
	if opts.MaxBackoff == 0 {
		opts.MaxBackoff = DefaultMaxBackoff
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	if opts.Sleep == nil {
		opts.Sleep = defaultSleep
	}
	defer func() {
		if count, bytes, statErr := s.Spool.Stats(); statErr == nil {
			res.PendingSegments = count
			res.PendingBytes = bytes
		}
	}()

	segments, err := s.Spool.Segments()
	if err != nil {
		return res, err
	}
	res.SegmentsScanned = len(segments)
	for _, seg := range segments {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		offset, attempts, nextAttemptMS, err := s.State.SpoolProgress(seg.Name)
		if err != nil {
			return res, err
		}
		if seg.Size == 0 || offset >= seg.Size {
			// Checkpoint already covered the whole file (for example a crash
			// after ACK before file cleanup): remove without resending.
			if err := s.Spool.Remove(seg.Name); err != nil {
				return res, err
			}
			if err := s.State.SpoolReset(seg.Name); err != nil {
				return res, err
			}
			res.SegmentsCompleted++
			continue
		}
		now := opts.Now()
		if !opts.IgnoreBackoff && nextAttemptMS > 0 && now.UnixMilli() < nextAttemptMS {
			res.SegmentsDeferred++
			continue
		}

		data, err := readSegmentFile(s.Spool.Dir(), seg.Name)
		if err != nil {
			return res, err
		}
		groups, err := parseSegmentGroups(seg.Name, data)
		if err != nil {
			return res, err
		}
		for {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			if offset >= int64(len(data)) {
				if err := s.Spool.Remove(seg.Name); err != nil {
					return res, err
				}
				if err := s.State.SpoolReset(seg.Name); err != nil {
					return res, err
				}
				res.SegmentsCompleted++
				break
			}
			plan, err := planNextBatch(seg.Name, data, groups, offset, opts.MaxSessionsPerBatch, opts.MaxBatchBytes)
			if err != nil {
				return res, err
			}
			if plan.Batch == nil {
				nowMS := opts.Now().UnixMilli()
				if err := s.State.SpoolAdvance(seg.Name, plan.EndOffset, nowMS); err != nil {
					return res, err
				}
				if err := s.Spool.Remove(seg.Name); err != nil {
					return res, err
				}
				if err := s.State.SpoolReset(seg.Name); err != nil {
					return res, err
				}
				res.SegmentsCompleted++
				break
			}
			sentThisCall := 0
			for {
				sendErr := s.Client.SendBatch(plan.Batch)
				if sendErr == nil {
					break
				}
				attempts++
				delay := backoffDelay(attempts, opts.BaseBackoff, opts.MaxBackoff, opts.randIntn)
				now := opts.Now()
				nextMS := now.Add(delay).UnixMilli()
				if err := s.State.SpoolFail(seg.Name, attempts, nextMS, now.UnixMilli()); err != nil {
					return res, err
				}
				sentThisCall++
				if sentThisCall >= opts.MaxAttempts {
					return res, fmt.Errorf("ship segment %s: %w (after %d attempt(s))", seg.Name, sendErr, sentThisCall)
				}
				if err := opts.Sleep(ctx, delay); err != nil {
					return res, err
				}
			}
			endOffset := plan.EndOffset
			nowMS := opts.Now().UnixMilli()
			if err := s.State.SpoolAdvance(seg.Name, endOffset, nowMS); err != nil {
				return res, err
			}
			res.BatchesAcked++
			res.SessionsShipped += len(plan.Batch.Sessions)
			offset = endOffset
			attempts = 0
			if offset >= int64(len(data)) {
				if err := s.Spool.Remove(seg.Name); err != nil {
					return res, err
				}
				if err := s.State.SpoolReset(seg.Name); err != nil {
					return res, err
				}
				res.SegmentsCompleted++
				break
			}
		}
	}
	return res, nil
}
