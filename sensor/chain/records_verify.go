package chain

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aperture-security/aperture/sensor/records"
	"github.com/aperture-security/aperture/sensor/ship"
)

const (
	maxSpoolVerifyBytes   = 256 * 1024 * 1024
	maxRecordVerifyErrors = 50
)

// RecordVerifyResult reports local spool <-> chain digest correlation.
type RecordVerifyResult struct {
	OK                  bool     `json:"ok"`
	ChainID             string   `json:"chainId,omitempty"`
	SpoolSegments       int      `json:"spoolSegments"`
	SpoolRecords        int      `json:"spoolRecords"`
	ChainRecordEntries  int      `json:"chainRecordEntries"`
	Matched             int      `json:"matched"`
	PendingMissing      int      `json:"pendingMissing,omitempty"`
	DeliveredNotInSpool int      `json:"deliveredNotInSpool,omitempty"`
	Errors              []string `json:"errors,omitempty"`
	Warnings            []string `json:"warnings,omitempty"`
}

type chainRecord struct {
	delivered   bool
	detailCanon string
}

func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func validateChainRecord(e Entry) (string, error) {
	if !strings.HasPrefix(e.Action, "record.") {
		return "", fmt.Errorf("not a record entry")
	}
	if e.Action != "record."+e.Target {
		return "", fmt.Errorf("action/target mismatch")
	}
	parsed, err := parseDetail(e.Detail)
	if err != nil {
		return "", err
	}
	detail, ok := parsed.(map[string]any)
	if !ok {
		return "", fmt.Errorf("detail is not an object")
	}
	if detail["format"] != "aperture-sensor-record-v1" ||
		detail["recordId"] != e.ID || detail["recordType"] != e.Target {
		return "", fmt.Errorf("digest manifest identity mismatch")
	}
	for _, field := range []string{"recordId", "recordType", "runId", "observedAt", "redactionStatus", "dataSha256", "envelopeSha256"} {
		if _, ok := detail[field].(string); !ok {
			return "", fmt.Errorf("digest manifest field %s missing or invalid", field)
		}
	}
	for _, field := range []string{"dataSha256", "envelopeSha256"} {
		value, _ := detail[field].(string)
		if !validSHA256(value) {
			return "", fmt.Errorf("digest manifest field %s invalid", field)
		}
	}
	canon, err := canonicalJSON(detail)
	if err != nil {
		return "", err
	}
	return canon, nil
}

// VerifySpoolRecords correlates pending local spool records with chain
// record.* digest manifests. It never ships or prints record contents.
func (l *Ledger) VerifySpoolRecords(spoolDir string, publicKey []byte) (RecordVerifyResult, error) {
	var res RecordVerifyResult
	meta, err := l.Meta()
	if err != nil {
		return res, err
	}
	res.ChainID = meta.ChainID
	verified, err := l.Verify(publicKey)
	if err != nil {
		return res, err
	}
	if !verified.OK {
		res.Errors = append(res.Errors, verified.Errors...)
		return res, nil
	}

	truncated := false
	addError := func(format string, args ...any) {
		if truncated {
			return
		}
		if len(res.Errors) >= maxRecordVerifyErrors {
			res.Errors = append(res.Errors, "additional verification errors truncated")
			truncated = true
			return
		}
		res.Errors = append(res.Errors, fmt.Sprintf(format, args...))
	}

	rows, err := l.db.Query(`SELECT seq, entry_id, ts, actor, action, target, detail,
		prev_hash, entry_hash, delivered FROM chain_entries WHERE action LIKE 'record.%' ORDER BY seq`)
	if err != nil {
		return res, err
	}
	chainRecords := map[string]chainRecord{}
	for rows.Next() {
		var e Entry
		var detail string
		var delivered int
		if err := rows.Scan(&e.Seq, &e.ID, &e.TS, &e.Actor, &e.Action, &e.Target,
			&detail, &e.PrevHash, &e.EntryHash, &delivered); err != nil {
			rows.Close()
			return res, err
		}
		e.Detail = json.RawMessage(detail)
		canon, err := validateChainRecord(e)
		if err != nil {
			addError("chain record entry %d invalid: %v", e.Seq, err)
			continue
		}
		if _, duplicate := chainRecords[e.ID]; duplicate {
			addError("duplicate chain record id %s", e.ID)
			continue
		}
		chainRecords[e.ID] = chainRecord{delivered: delivered != 0, detailCanon: canon}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}
	res.ChainRecordEntries = len(chainRecords)

	spoolRecords := map[string]string{}
	sp, err := ship.OpenSpoolReadOnly(spoolDir, ship.SpoolOptions{})
	if err != nil {
		if !os.IsNotExist(err) {
			return res, err
		}
	} else {
		segments, err := sp.Segments()
		if err != nil {
			return res, err
		}
		res.SpoolSegments = len(segments)
		var totalBytes int64
		for _, seg := range segments {
			totalBytes += seg.Size
			if totalBytes > maxSpoolVerifyBytes {
				addError("spool exceeds %d byte verification bound", maxSpoolVerifyBytes)
				break
			}
			path := filepath.Join(sp.Dir(), seg.Name)
			info, err := os.Lstat(path)
			if err != nil {
				addError("spool segment %s unavailable", seg.Name)
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				addError("spool segment %s is not a regular file", seg.Name)
				continue
			}
			f, err := os.Open(path)
			if err != nil {
				addError("spool segment %s unreadable", seg.Name)
				continue
			}
			scanner := bufio.NewScanner(f)
			scanner.Buffer(make([]byte, 64*1024), 64*1024*1024+1)
			lineNo := 0
			for scanner.Scan() {
				lineNo++
				env, err := records.DecodeEnvelope(scanner.Bytes())
				if err != nil {
					addError("spool segment %s line %d is not a valid redacted record", seg.Name, lineNo)
					continue
				}
				detail, err := recordDigestFields(env)
				if err != nil {
					addError("spool segment %s line %d digest failed: %v", seg.Name, lineNo, err)
					continue
				}
				canon, err := canonicalJSON(detail)
				if err != nil {
					addError("spool segment %s line %d digest canonicalization failed", seg.Name, lineNo)
					continue
				}
				if previous, exists := spoolRecords[env.RecordID]; exists {
					if previous != canon {
						addError("spool record %s has conflicting duplicate content", env.RecordID)
					}
					continue
				}
				spoolRecords[env.RecordID] = canon
			}
			if err := scanner.Err(); err != nil {
				addError("spool segment %s read failed: %v", seg.Name, err)
			}
			_ = f.Close()
		}
	}
	res.SpoolRecords = len(spoolRecords)
	seen := map[string]bool{}
	for id, spoolCanon := range spoolRecords {
		chainRec, ok := chainRecords[id]
		if !ok {
			addError("spool record %s has no chain digest entry", id)
			continue
		}
		if spoolCanon != chainRec.detailCanon {
			addError("spool record %s does not match its chain digest", id)
			continue
		}
		res.Matched++
		seen[id] = true
	}
	ids := make([]string, 0, len(chainRecords))
	for id := range chainRecords {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if seen[id] {
			continue
		}
		if !chainRecords[id].delivered {
			res.PendingMissing++
			addError("pending chain record %s is missing from spool", id)
		} else {
			res.DeliveredNotInSpool++
		}
	}
	res.OK = len(res.Errors) == 0
	return res, nil
}
