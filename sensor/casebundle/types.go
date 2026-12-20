// Package casebundle builds and verifies portable, offline investigation
// bundles with SHA-512 integrity manifests and optional ML-DSA-65 signatures.
package casebundle

import (
	"time"

	"github.com/aperture-security/aperture/sensor/contract"
)

const (
	SchemaVersion     = 1
	ToolName          = "aperture-sensor"
	ServerToolName    = "aperture-server"
	ToolVersion       = "1"
	ManifestFile      = "manifest.json"
	SignatureFile     = "manifest.json.sig"
	SigningPublicFile = "signing.pub"
	maxEvidenceFiles  = 128
	maxEvidenceBytes  = 16 * 1024 * 1024
	maxManifestBytes  = 4 * 1024 * 1024
	maxFileBytes      = 64 * 1024 * 1024
)

type BuildOptions struct {
	CaseID       string
	OutDir       string
	CreatedAt    time.Time
	EvidenceMode string // none | redacted | raw
	// SigningSeed is an optional 32-byte ML-DSA-65 seed. Raw seeds are never
	// written to the bundle; only the public key is included.
	SigningSeed []byte
}

type BuildResult struct {
	CaseID        string   `json:"caseId"`
	OutDir        string   `json:"outDir"`
	Sessions      int      `json:"sessions"`
	Events        int      `json:"events"`
	Findings      int      `json:"findings"`
	EvidenceFiles int      `json:"evidenceFiles"`
	Signed        bool     `json:"signed"`
	Warnings      []string `json:"warnings,omitempty"`
}

type Manifest struct {
	SchemaVersion int             `json:"schemaVersion"`
	CaseID        string          `json:"caseId"`
	CreatedAt     string          `json:"createdAt"`
	Tool          string          `json:"tool"`
	ToolVersion   string          `json:"toolVersion"`
	EvidenceMode  string          `json:"evidenceMode"`
	Files         []ManifestEntry `json:"files"`
}

type ManifestEntry struct {
	Path         string `json:"path"`
	Kind         string `json:"kind"`
	SHA512       string `json:"sha512"`
	Bytes        int64  `json:"bytes"`
	Records      int    `json:"records,omitempty"`
	SourcePath   string `json:"sourcePath,omitempty"`
	SourceSHA512 string `json:"sourceSha512,omitempty"`
}

type SeedRecord struct {
	SessionID         string   `json:"sessionId"`
	ExternalSessionID string   `json:"externalSessionId"`
	ToolSlug          string   `json:"toolSlug"`
	AgentID           string   `json:"agentId"`
	UserEmail         string   `json:"userEmail"`
	MachineID         string   `json:"machineId"`
	Hostname          string   `json:"hostname"`
	StartedAt         string   `json:"startedAt"`
	EndedAt           string   `json:"endedAt,omitempty"`
	RepoRemote        string   `json:"repoRemote,omitempty"`
	GitBranch         string   `json:"gitBranch,omitempty"`
	ParentSessionID   string   `json:"parentSessionId,omitempty"`
	SessionTreeID     string   `json:"sessionTreeId,omitempty"`
	SubAgentID        string   `json:"subAgentId,omitempty"`
	Tags              []string `json:"tags,omitempty"`
}

type EventRecord struct {
	contract.ActionEvent
	ToolSlug          string `json:"toolSlug"`
	ExternalSessionID string `json:"externalSessionId"`
	UserEmail         string `json:"userEmail"`
	MachineID         string `json:"machineId"`
	Hostname          string `json:"hostname"`
}

type VerifyResult struct {
	CaseID         string   `json:"caseId"`
	Files          int      `json:"files"`
	Records        int      `json:"records"`
	EvidenceMode   string   `json:"evidenceMode"`
	Signed         bool     `json:"signed"`
	Trusted        bool     `json:"trusted"`
	IntegrityValid bool     `json:"integrityValid"`
	Warnings       []string `json:"warnings,omitempty"`
}
