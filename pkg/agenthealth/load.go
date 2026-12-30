package agenthealth

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/osshield/fallbck/pkg/db"
	"github.com/osshield/fallbck/pkg/m365"
	"github.com/osshield/fallbck/pkg/remote"
)

// LoadInput gathers what Evaluate looks at for one agent. Only jobs within the scope
// are considered; what those jobs refer to is read unscoped, since the alerts name
// nothing but the job. Lookups that fail skip their checks.
func LoadInput(ctx context.Context, d *db.DB, agent *db.Agent, jobs db.Scope, serverVersion string, now time.Time) Input {
	in := Input{Agent: agent, ServerVersion: serverVersion, Now: now,
		ConnectionURLs: map[uuid.UUID]string{}, ConnectionProviders: map[uuid.UUID]string{},
		Tenants: map[uuid.UUID]*m365.Tenant{}, Remotes: map[uuid.UUID]*remote.Remote{}}
	if all, err := d.ListJobs(ctx, jobs); err == nil {
		for _, j := range all {
			if j.AgentID == agent.ID {
				in.Jobs = append(in.Jobs, j)
			}
		}
	}
	in.LastRuns, _ = d.LatestRunByJob(ctx)
	for _, j := range in.Jobs {
		switch {
		case j.IsVCS() && j.VCSConfig != nil:
			// checked against their connection's provider and, with an agent credential
			// profile, its URL
			if _, seen := in.ConnectionProviders[j.VCSConfig.ConnectionID]; seen {
				continue
			}
			if c, err := d.GetConnectionByID(ctx, j.VCSConfig.ConnectionID, db.Unscoped); err == nil {
				in.ConnectionURLs[c.ID], in.ConnectionProviders[c.ID] = c.BaseURL, c.Provider
			}
		case j.IsM365() && j.M365Config != nil && j.M365Config.Profile != "":
			// with a profile, against their tenant's ids
			if in.Tenants[j.M365Config.TenantID] != nil {
				continue
			}
			if t, err := d.GetTenantByID(ctx, j.M365Config.TenantID, db.Unscoped); err == nil {
				in.Tenants[t.ID] = t
			}
		case j.IsRemote() && j.RemoteConfig != nil:
			// against their remote's backend and, with a profile, its identity
			if in.Remotes[j.RemoteConfig.RemoteID] != nil {
				continue
			}
			if rem, err := d.GetRemoteByID(ctx, j.RemoteConfig.RemoteID, db.Unscoped); err == nil {
				in.Remotes[rem.ID] = rem
			}
		}
	}
	return in
}
