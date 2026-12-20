package casebundle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	pathpkg "path"
	"path/filepath"
	"strings"
	"time"

	apcrypto "github.com/aperture-security/aperture/sensor/crypto"
)

func safeManifestPath(p string) bool {
	if p == "" || len(p) > 512 || strings.Contains(p, "\\") || strings.HasPrefix(p, "/") || filepath.IsAbs(p) {
		return false
	}
	if pathpkg.Clean(p) != p || p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func validSHA512Hex(s string) bool {
	if len(s) != 128 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return false
		}
	}
	return true
}

func countJSONLines(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	if data[len(data)-1] != '\n' {
		return 0, fmt.Errorf("record file is not newline terminated")
	}
	lines := bytes.Count(data, []byte{'\n'})
	for _, line := range bytes.Split(bytes.TrimSuffix(data, []byte{'\n'}), []byte{'\n'}) {
		if len(line) == 0 || !json.Valid(line) {
			return 0, fmt.Errorf("invalid NDJSON record")
		}
	}
	return lines, nil
}

// Verify checks directory contents against manifest.json (SHA-512 digests,
// record counts, safe relative paths, no symlinks/unlisted files), then
// verifies an optional ML-DSA-65 signature. Passing publicKey anchors trust;
// without it a bundled signature is verified only for self-consistency.
func Verify(dir string, publicKey []byte) (*VerifyResult, error) {
	rootInfo, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("case path must be a real directory")
	}
	manifestPath := filepath.Join(dir, ManifestFile)
	mInfo, err := os.Lstat(manifestPath)
	if err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if !mInfo.Mode().IsRegular() || mInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("manifest must be a regular file")
	}
	if mInfo.Size() > maxManifestBytes {
		return nil, fmt.Errorf("manifest exceeds %d bytes", maxManifestBytes)
	}
	manifestRaw, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, err
	}
	var manifest Manifest
	dec := json.NewDecoder(bytes.NewReader(manifestRaw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("manifest: trailing data")
	}
	if manifest.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("manifest schemaVersion must be %d", SchemaVersion)
	}
	if !caseIDRe.MatchString(manifest.CaseID) {
		return nil, fmt.Errorf("manifest caseId is invalid")
	}
	if _, err := time.Parse(time.RFC3339Nano, manifest.CreatedAt); err != nil {
		return nil, fmt.Errorf("manifest createdAt is invalid RFC3339")
	}
	if (manifest.Tool != ToolName && manifest.Tool != ServerToolName) || manifest.ToolVersion == "" {
		return nil, fmt.Errorf("manifest tool identity is invalid")
	}
	if manifest.EvidenceMode != "none" && manifest.EvidenceMode != "redacted" && manifest.EvidenceMode != "raw" {
		return nil, fmt.Errorf("manifest evidenceMode is invalid")
	}
	if len(manifest.Files) == 0 || len(manifest.Files) > 10_000 {
		return nil, fmt.Errorf("manifest files list is empty or too large")
	}

	listed := map[string]ManifestEntry{}
	kinds := map[string]bool{}
	for _, entry := range manifest.Files {
		if !safeManifestPath(entry.Path) {
			return nil, fmt.Errorf("manifest path is unsafe: %q", entry.Path)
		}
		if entry.Path == ManifestFile || entry.Path == SignatureFile {
			return nil, fmt.Errorf("manifest must not list reserved file %q", entry.Path)
		}
		if _, dup := listed[entry.Path]; dup {
			return nil, fmt.Errorf("duplicate manifest path %q", entry.Path)
		}
		if !validSHA512Hex(entry.SHA512) {
			return nil, fmt.Errorf("%s: invalid sha512 digest", entry.Path)
		}
		if entry.Bytes < 0 || entry.Bytes > maxFileBytes {
			return nil, fmt.Errorf("%s: invalid byte count", entry.Path)
		}
		switch entry.Kind {
		case "sessions", "events", "findings", "indicators", "audit":
			if entry.Path != entry.Kind+".ndjson" {
				return nil, fmt.Errorf("%s: record files must use canonical names", entry.Path)
			}
			if entry.Records < 0 {
				return nil, fmt.Errorf("%s: invalid record count", entry.Path)
			}
		case "metadata":
			if entry.Path != "case.json" {
				return nil, fmt.Errorf("%s: metadata must use case.json", entry.Path)
			}
			if entry.Records != 0 {
				return nil, fmt.Errorf("%s: metadata entries must not declare records", entry.Path)
			}
		case "evidence":
			if !strings.HasPrefix(entry.Path, "evidence/") {
				return nil, fmt.Errorf("%s: evidence must live under evidence/", entry.Path)
			}
			if entry.Records != 0 {
				return nil, fmt.Errorf("%s: evidence entries must not declare records", entry.Path)
			}
		case "signing-public-key":
			if entry.Path != SigningPublicFile {
				return nil, fmt.Errorf("%s: signing key must use %s", entry.Path, SigningPublicFile)
			}
			if entry.Records != 0 {
				return nil, fmt.Errorf("%s: signing key entries must not declare records", entry.Path)
			}
		default:
			return nil, fmt.Errorf("%s: unknown manifest file kind %q", entry.Path, entry.Kind)
		}
		listed[entry.Path] = entry
		kinds[entry.Kind] = true
	}
	for _, required := range []string{"sessions", "events", "findings"} {
		if !kinds[required] {
			return nil, fmt.Errorf("manifest missing required %s record file", required)
		}
	}

	// Walk the real directory tree: reject symlinks, odd file types, extra
	// directories, and any file not vouched for by the manifest.
	actual := map[string]bool{}
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		relSlash := filepath.ToSlash(rel)
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("case contains symlink: %s", relSlash)
		}
		if d.IsDir() {
			if relSlash != "evidence" {
				return fmt.Errorf("case contains unexpected directory: %s", relSlash)
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("case contains non-regular file: %s", relSlash)
		}
		switch relSlash {
		case ManifestFile, SignatureFile:
		default:
			if _, ok := listed[relSlash]; !ok {
				return fmt.Errorf("case contains unlisted file: %s", relSlash)
			}
		}
		actual[relSlash] = true
		return nil
	})
	if err != nil {
		return nil, err
	}
	for p := range listed {
		if !actual[p] {
			return nil, fmt.Errorf("manifest file missing: %s", p)
		}
	}

	fileBytes := map[string][]byte{}
	result := &VerifyResult{CaseID: manifest.CaseID, Files: len(manifest.Files), EvidenceMode: manifest.EvidenceMode, IntegrityValid: true}
	for _, entry := range manifest.Files {
		info, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(entry.Path)))
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s: must be a regular file", entry.Path)
		}
		if info.Size() != entry.Bytes {
			return nil, fmt.Errorf("%s: byte size mismatch", entry.Path)
		}
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(entry.Path)))
		if err != nil {
			return nil, err
		}
		if sha512Hex(data) != entry.SHA512 {
			return nil, fmt.Errorf("%s: sha512 mismatch", entry.Path)
		}
		switch entry.Kind {
		case "sessions", "events", "findings", "indicators", "audit":
			lines, err := countJSONLines(data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", entry.Path, err)
			}
			if lines != entry.Records {
				return nil, fmt.Errorf("%s: record count mismatch (%d != %d)", entry.Path, lines, entry.Records)
			}
			result.Records += lines
		}
		fileBytes[entry.Path] = data
	}

	sigPath := filepath.Join(dir, SignatureFile)
	sigInfo, sigErr := os.Lstat(sigPath)
	hasSig := sigErr == nil
	if sigErr != nil && !os.IsNotExist(sigErr) {
		return nil, sigErr
	}
	if hasSig && (!sigInfo.Mode().IsRegular() || sigInfo.Mode()&os.ModeSymlink != 0) {
		return nil, fmt.Errorf("signature must be a regular file")
	}
	bundledPub, hasBundledPub := fileBytes[SigningPublicFile]
	if hasSig {
		if !hasBundledPub {
			return nil, fmt.Errorf("signature present but %s is not listed", SigningPublicFile)
		}
		sig, err := os.ReadFile(sigPath)
		if err != nil {
			return nil, err
		}
		if len(sig) == 0 || len(sig) > 1024*1024 {
			return nil, fmt.Errorf("signature size invalid")
		}
		verifyKey := bundledPub
		if len(publicKey) > 0 {
			verifyKey = publicKey
			result.Trusted = true
		} else {
			result.Warnings = append(result.Warnings, "signature verified against bundled public key only (not trust-anchored)")
		}
		if err := apcrypto.VerifySign(apcrypto.MLDSA65, verifyKey, manifestRaw, sig); err != nil {
			return nil, fmt.Errorf("case signature invalid: %w", err)
		}
		result.Signed = true
	} else {
		if len(publicKey) > 0 {
			return nil, fmt.Errorf("signature required when verifying with an explicit public key")
		}
		if hasBundledPub {
			return nil, fmt.Errorf("%s present without signature", SigningPublicFile)
		}
		result.Warnings = append(result.Warnings, "case is unsigned; integrity verified only")
	}
	return result, nil
}
