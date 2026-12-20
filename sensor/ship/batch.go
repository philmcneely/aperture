package ship

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
	"github.com/aperture-security/aperture/sensor/records"
)

const maxSegmentReadBytes = 64 * 1024 * 1024

type segmentGroup struct {
	start      int64
	end        int64
	session    records.SessionData
	events     []contract.ActionEvent
	endpoint   records.Endpoint
	observedAt time.Time
}

type batchPlan struct {
	Batch     *contract.IngestBatch
	EndOffset int64
}

func parseSegmentGroups(segmentName string, data []byte) ([]segmentGroup, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if data[len(data)-1] != '\n' {
		return nil, fmt.Errorf("spool segment %s: truncated NDJSON (missing newline)", segmentName)
	}
	var groups []segmentGroup
	var cur *segmentGroup
	offset := int64(0)
	for offset < int64(len(data)) {
		rel := bytes.IndexByte(data[offset:], '\n')
		if rel < 0 {
			return nil, fmt.Errorf("spool segment %s: truncated NDJSON", segmentName)
		}
		lineStart := offset
		lineEnd := offset + int64(rel) + 1
		line := bytes.TrimSpace(data[lineStart : lineEnd-1])
		env, err := records.DecodeEnvelope(line)
		if err != nil {
			return nil, fmt.Errorf("spool segment %s offset %d: %w", segmentName, lineStart, err)
		}
		observed, err := time.Parse(time.RFC3339Nano, env.ObservedAt)
		if err != nil {
			return nil, fmt.Errorf("spool segment %s offset %d: %w", segmentName, lineStart, err)
		}
		if cur == nil {
			cur = &segmentGroup{start: 0}
		}
		updateGroup := func(g *segmentGroup) {
			if g.endpoint.MachineID == "" && g.endpoint.Hostname == "" && g.endpoint.UserEmail == "" {
				g.endpoint = env.Endpoint
			}
			if observed.After(g.observedAt) {
				g.observedAt = observed
			}
			g.end = lineEnd
		}
		switch env.RecordType {
		case records.RecordSession:
			if cur.session.SessionID != "" {
				cur.end = lineStart
				groups = append(groups, *cur)
				cur = &segmentGroup{start: lineStart}
			}
			var sd records.SessionData
			dec := json.NewDecoder(bytes.NewReader(env.Data))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&sd); err != nil {
				return nil, fmt.Errorf("spool segment %s offset %d: session payload: %w", segmentName, lineStart, err)
			}
			if sd.SessionID == "" {
				return nil, fmt.Errorf("spool segment %s offset %d: session payload missing sessionId", segmentName, lineStart)
			}
			if sd.Turns == nil {
				sd.Turns = []contract.Turn{}
			}
			cur.session = sd
			updateGroup(cur)
		case records.RecordEvent:
			if cur.session.SessionID == "" {
				return nil, fmt.Errorf("spool segment %s offset %d: event record without preceding session record", segmentName, lineStart)
			}
			var ev contract.ActionEvent
			dec := json.NewDecoder(bytes.NewReader(env.Data))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&ev); err != nil {
				return nil, fmt.Errorf("spool segment %s offset %d: event payload: %w", segmentName, lineStart, err)
			}
			if ev.SessionID != cur.session.SessionID {
				return nil, fmt.Errorf("spool segment %s offset %d: event session %s does not match current session %s",
					segmentName, lineStart, ev.SessionID, cur.session.SessionID)
			}
			cur.events = append(cur.events, ev)
			updateGroup(cur)
		default:
			updateGroup(cur)
		}
		offset = lineEnd
	}
	if cur != nil && cur.session.SessionID != "" {
		cur.end = int64(len(data))
		groups = append(groups, *cur)
	}
	return groups, nil
}

func planNextBatch(segmentName string, data []byte, groups []segmentGroup, startOffset int64, maxSessions int, maxBytes int64) (*batchPlan, error) {
	if startOffset < 0 || startOffset > int64(len(data)) {
		return nil, fmt.Errorf("spool segment %s: invalid checkpoint offset %d", segmentName, startOffset)
	}
	if startOffset == int64(len(data)) {
		return &batchPlan{EndOffset: startOffset}, nil
	}
	if len(groups) == 0 {
		// Stream contains only non-shippable local records (for example a
		// findings-only stream); consumers may acknowledge and remove it.
		return &batchPlan{EndOffset: int64(len(data))}, nil
	}
	first := -1
	for i := range groups {
		if groups[i].start == startOffset {
			first = i
			break
		}
	}
	if first < 0 {
		return nil, fmt.Errorf("spool segment %s: checkpoint offset %d is not a session boundary", segmentName, startOffset)
	}
	last := first
	var selectedBytes int64
	for last < len(groups) {
		g := groups[last]
		size := g.end - g.start
		if last > first {
			if maxSessions > 0 && last-first >= maxSessions {
				break
			}
			if maxBytes > 0 && selectedBytes+size > maxBytes {
				break
			}
		}
		selectedBytes += size
		last++
	}
	if maxBytes > 0 && selectedBytes > maxBytes {
		return nil, fmt.Errorf("spool segment %s: session group exceeds max batch bytes (%d > %d)", segmentName, selectedBytes, maxBytes)
	}
	selected := groups[first:last]
	endOffset := selected[len(selected)-1].end
	sessions := make([]contract.Session, 0, len(selected))
	for _, g := range selected {
		actions := append([]contract.ActionEvent{}, g.events...)
		sessions = append(sessions, g.session.Contract(actions))
	}
	endpoint := selected[0].endpoint
	if endpoint.MachineID == "" || endpoint.Hostname == "" || endpoint.UserEmail == "" {
		a := selected[0].session.Attribution
		if endpoint.MachineID == "" {
			endpoint.MachineID = a.MachineID
		}
		if endpoint.Hostname == "" {
			endpoint.Hostname = a.Hostname
		}
		if endpoint.UserEmail == "" {
			endpoint.UserEmail = a.UserEmail
		}
	}
	latest := selected[0].observedAt
	for _, g := range selected[1:] {
		if g.observedAt.After(latest) {
			latest = g.observedAt
		}
	}
	if latest.IsZero() {
		latest = time.Now().UTC()
	}
	contentHash := sha256.Sum256(data[startOffset:endOffset])
	sum := sha256.Sum256([]byte(fmt.Sprintf("spool|%s|%d|%d|%x", segmentName, startOffset, endOffset, contentHash)))
	batch := &contract.IngestBatch{
		BatchID:       "batch_spool_" + hex.EncodeToString(sum[:16]),
		SchemaVersion: contract.CurrentSchemaVersion,
		Attribution: contract.Attribution{
			UserEmail: endpoint.UserEmail, MachineID: endpoint.MachineID,
			Hostname: endpoint.Hostname, AgentID: "sensor:spool", ToolSlug: "sensor",
		},
		PushedAt: latest.UTC().Format(time.RFC3339),
		Sessions: sessions,
	}
	if err := contract.Validate(batch); err != nil {
		return nil, fmt.Errorf("spool segment %s: reconstructed batch invalid: %w", segmentName, err)
	}
	return &batchPlan{Batch: batch, EndOffset: endOffset}, nil
}

func readSegmentFile(dir, name string) ([]byte, error) {
	if !validSegmentName(name) {
		return nil, fmt.Errorf("spool: invalid segment name %q", name)
	}
	path := filepath.Join(dir, name)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("spool: segment %s must be a regular non-symlink file", name)
	}
	if info.Size() > maxSegmentReadBytes {
		return nil, fmt.Errorf("spool: segment %s exceeds %d bytes", name, maxSegmentReadBytes)
	}
	return os.ReadFile(path)
}
