package api

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/osshield/fallbck/pkg/auth"
	"github.com/osshield/fallbck/pkg/db"
)

// EnrollRequest is sent by an agent to enroll with the central server
type EnrollRequest struct {
	Token     string `json:"token"`
	Hostname  string `json:"hostname"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Version   string `json:"version"`
	IPAddress string `json:"ip_address,omitempty"`
	// AgentType is "filesystem" (default) or "database"
	AgentType string `json:"agent_type,omitempty"`
	// PVEHost is set by a filesystem agent running on a Proxmox VE node
	PVEHost bool `json:"pve_host,omitempty"`
	// DockerHost is set by a filesystem agent that can reach a Docker daemon
	DockerHost bool `json:"docker_host,omitempty"`
	// DBEngines are the database engines a filesystem agent can back up (postgres,
	// mysql, mongodb by their client tools; mssql always). DBTools is the older yes/no
	// form, still sent for servers and agents that predate the list.
	DBEngines []string `json:"db_engines,omitempty"`
	DBTools   bool     `json:"db_tools,omitempty"`
	// GitVersion is the git a filesystem agent found ("2.43.0"; VCS jobs need 2.31 or
	// newer) and GitLFS whether git-lfs is installed
	GitVersion string `json:"git_version,omitempty"`
	GitLFS     bool   `json:"git_lfs,omitempty"`
	// VCSProviders are the VCS providers a filesystem agent can list repositories
	// of (git, gitlab, github); agents that predate the list only run git jobs
	VCSProviders []string `json:"vcs_providers,omitempty"`
	// RemoteBackends are the remote backends a filesystem agent can back up (s3,
	// azureblob, sftp, smb, webdav); agents that predate remote jobs send none
	RemoteBackends []string `json:"remote_backends,omitempty"`
}

// EnrollResponse contains the credentials and configuration needed for the agent to start.
// Everything the agent talks to (HTTP API, PBS proxy, Temporal gRPC) lives behind ServerURL.
type EnrollResponse struct {
	AgentID        uuid.UUID `json:"agent_id"`
	TaskQueue      string    `json:"task_queue"`
	Namespace      string    `json:"namespace"`
	AuthToken      string    `json:"auth_token"`
	TokenExpiresAt time.Time `json:"token_expires_at"`
	ServerURL      string    `json:"server_url"`
	// ServerCAPEM optionally carries a private CA bundle the agent must trust for ServerURL
	ServerCAPEM string `json:"server_ca_pem,omitempty"`
	ProxyURL    string `json:"proxy_url"`
}

// RotateTokenResponse carries a freshly issued agent token
type RotateTokenResponse struct {
	AuthToken      string    `json:"auth_token"`
	TokenExpiresAt time.Time `json:"token_expires_at"`
}

// CreateTokenRequest is used by the admin UI/CLI to create an agent enrollment token
type CreateTokenRequest struct {
	Name      string    `json:"name"`
	MaxUses   int       `json:"max_uses"` // 0 for unlimited, default 1
	ExpiresAt time.Time `json:"expires_at"`
	// Labels are copied onto every agent enrolled with the token
	Labels db.Labels `json:"labels"`
}

// CreateTokenResponse returns the raw one-time enrollment token to the admin
type CreateTokenResponse struct {
	ID        uuid.UUID `json:"id"`
	Name      string    `json:"name"`
	RawToken  string    `json:"raw_token"`
	ExpiresAt time.Time `json:"expires_at"`
	MaxUses   int       `json:"max_uses"`
	Labels    db.Labels `json:"labels"`
}

// HeartbeatRequest is sent by an agent periodically
type HeartbeatRequest struct {
	AgentID uuid.UUID `json:"agent_id"`
	Status  string    `json:"status"`
	Version string    `json:"version"`
	// PVEHost reports whether the agent runs on a Proxmox VE node
	PVEHost bool `json:"pve_host,omitempty"`
	// DockerHost reports whether a Docker daemon answers on the agent's host
	DockerHost bool `json:"docker_host,omitempty"`
	// DBEngines / DBTools: see EnrollRequest
	DBEngines []string `json:"db_engines,omitempty"`
	DBTools   bool     `json:"db_tools,omitempty"`
	// GitVersion / GitLFS / VCSProviders / RemoteBackends: see EnrollRequest
	GitVersion     string   `json:"git_version,omitempty"`
	GitLFS         bool     `json:"git_lfs,omitempty"`
	VCSProviders   []string `json:"vcs_providers,omitempty"`
	RemoteBackends []string `json:"remote_backends,omitempty"`
	// Inventory is the compact inventory summary (inventory.Summary), attached every
	// few minutes rather than with every heartbeat
	Inventory json.RawMessage `json:"inventory,omitempty"`
	// SelfUpdate reports that the agent can replace its own binary
	SelfUpdate bool `json:"self_update,omitempty"`
	// UpdateError is the agent's last self-update failure, repeated until it restarts
	UpdateError string `json:"update_error,omitempty"`
}

// AgentUpdate tells an agent to replace its binary: URL is the server path of the
// binary (agent token auth), SHA256 its digest
type AgentUpdate struct {
	Version string `json:"version"`
	// URL serves the extracted binary and SHA256 its digest: what agents from before
	// release signing use. Newer agents ignore both.
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	// ArchiveURL serves the goreleaser archive named Archive; ChecksumsURL and
	// BundleURL the release's checksums file and its Sigstore bundle. The agent
	// verifies the bundle, then the archive against the signed checksums.
	Archive      string `json:"archive,omitempty"`
	ArchiveURL   string `json:"archive_url,omitempty"`
	ChecksumsURL string `json:"checksums_url,omitempty"`
	BundleURL    string `json:"bundle_url,omitempty"`
}

// MergeAgentRequest moves the jobs and runs of one agent onto another and deletes
// the first (POST /agents/{id}/merge): used to retire a fallbck-db-agent in favour of
// the combined fallbck-agent on the same host
type MergeAgentRequest struct {
	Into uuid.UUID `json:"into"`
}

// MergeAgentResponse reports what was moved
type MergeAgentResponse struct {
	Status    string    `json:"status"`
	From      uuid.UUID `json:"from"`
	Into      uuid.UUID `json:"into"`
	JobsMoved int64     `json:"jobs_moved"`
	RunsMoved int64     `json:"runs_moved"`
}

// HeartbeatResponse acknowledges a heartbeat and carries server-side agent settings
type HeartbeatResponse struct {
	Status string `json:"status"`
	// DebugLogging tells the agent to raise its log level to debug (web UI toggle)
	DebugLogging bool `json:"debug_logging"`
	// Update is set when the agent should update itself to the server's version
	Update *AgentUpdate `json:"update,omitempty"`
	// VCSJobs are the VCS jobs assigned to the agent; it deletes the mirrors of any
	// other job after a grace period. Absent (an older server, or the lookup failed)
	// means unknown: the agent then deletes nothing.
	VCSJobs *[]uuid.UUID `json:"vcs_jobs,omitempty"`
}

// SetAgentDebugRequest toggles an agent's remote debug logging; the same shape
// toggles auto-update
type SetAgentDebugRequest struct {
	Enabled bool `json:"enabled"`
}

// CreateAPIKeyRequest creates an admin API key for fallbck-ctl / automation
type CreateAPIKeyRequest struct {
	Name      string     `json:"name"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// Role and Selector are the key's one binding; the creator must already hold
	// every permission of the role on a selector this one narrows. Default: admin
	// on everything.
	Role     string      `json:"role"`
	Selector db.Selector `json:"selector"`
}

// CreateAPIKeyResponse returns the raw key exactly once
type CreateAPIKeyResponse struct {
	ID        uuid.UUID   `json:"id"`
	Name      string      `json:"name"`
	RawKey    string      `json:"raw_key"`
	ExpiresAt *time.Time  `json:"expires_at,omitempty"`
	Role      string      `json:"role"`
	Selector  db.Selector `json:"selector"`
}

// MeResponse describes the authenticated admin principal
type MeResponse struct {
	Kind    string `json:"kind"`
	Subject string `json:"subject"`
	Email   string `json:"email,omitempty"`
	Name    string `json:"name,omitempty"`
	// Permissions is the union over every binding, whatever its selector: what the
	// principal can do somewhere. The UI hides the rest; the server checks anyway.
	Permissions []string       `json:"permissions"`
	Bindings    []auth.Binding `json:"bindings"`
	Server      ServerInfo     `json:"server"`
}

// ServerInfo is what the web UI needs to know about the server
type ServerInfo struct {
	Version string `json:"version"`
	// Timezone is the one job schedules run in
	Timezone string `json:"timezone"`
	// TemporalUI: the Temporal Web UI is served under /temporal/
	TemporalUI bool `json:"temporal_ui"`
	// AgentUpdates: agents can update themselves from this server
	AgentUpdates bool `json:"agent_updates"`
}

// CreateTargetRequest registers a backup target. AuthToken is the PBS API token
// ("user@realm!tokenid=secret" or with the PBSAPIToken= prefix); it is stored and
// used only server-side.
type CreateTargetRequest struct {
	Name        string `json:"name"`
	TargetType  string `json:"target_type"`
	Endpoint    string `json:"endpoint"`
	Datastore   string `json:"datastore"`
	Namespace   string `json:"namespace"`
	AuthToken   string `json:"auth_token"`
	Fingerprint string `json:"fingerprint"`
	TLSVerify   bool   `json:"tls_verify"`
	PxarFormat  string `json:"pxar_format"`
	// Labels: nil on update keeps the stored labels
	Labels db.Labels `json:"labels"`
	// EncryptionMode none | encrypt ("" = none on create, unchanged on update).
	// KeyRingID attaches the target to an existing key ring (shared key, shared
	// dedup); empty with encrypt creates a ring named after the target.
	EncryptionMode string `json:"encryption_mode"`
	KeyRingID      string `json:"key_ring_id"`
	// MasterPublicKey (RSA, PEM) is stored on the target's key ring and wraps the
	// encryption key into every snapshot for recovery; nil keeps the stored one, ""
	// clears it
	MasterPublicKey *string `json:"master_public_key"`
}

// CloneTargetRequest creates a target from an existing one with another namespace
// (POST /targets/{id}/clone); the API token is copied server-side
type CloneTargetRequest struct {
	Name       string `json:"name"`
	Namespace  string `json:"namespace"`
	PxarFormat string `json:"pxar_format,omitempty"`
}

// PBSCredentials are handed to an agent for a job configured with direct_pbs
type PBSCredentials struct {
	Endpoint    string `json:"endpoint"`
	Datastore   string `json:"datastore"`
	Namespace   string `json:"namespace"`
	Fingerprint string `json:"fingerprint"`
	TLSVerify   bool   `json:"tls_verify"`
	// APIToken is the canonical user@realm!tokenid:secret
	APIToken string `json:"api_token"`
}

// BackupTicketHeader carries the backup ticket on agent HTTP requests
const BackupTicketHeader = "X-Fallbck-Backup-Ticket"
