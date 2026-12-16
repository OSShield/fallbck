package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/osshield/fallbck/pkg/db"
	"github.com/osshield/fallbck/pkg/pbs"
)

// TokenPermissions asks PBS what the target's API token may do: GET
// /api2/json/access/permissions as the token itself, which needs no privilege
// ("limited to own privileges"). path "" lists every path where the token holds
// something; a path asks about that one. TLS is the backup tunnel's: the target's
// fingerprint pin, else chain verification unless TLSVerify is off.
func TokenPermissions(ctx context.Context, target *db.BackupTarget, path string) (map[string]map[string]bool, error) {
	var query url.Values
	if path != "" {
		query = url.Values{"path": {path}}
	}
	var data map[string]map[string]any
	if err := getPBS(ctx, target, "/api2/json/access/permissions", query, &data); err != nil {
		return nil, fmt.Errorf("permission query: %w", err)
	}
	// propagate comes as a bool, or as 0/1 from older versions
	out := make(map[string]map[string]bool, len(data))
	for p, privs := range data {
		out[p] = make(map[string]bool, len(privs))
		for priv, v := range privs {
			switch b := v.(type) {
			case bool:
				out[p][priv] = b
			case float64:
				out[p][priv] = b != 0
			default:
				out[p][priv] = true
			}
		}
	}
	return out, nil
}

// DatastoreUsage asks PBS how full the target's datastore is, as the target's token.
// PBS answers holders of Datastore.Backup on the datastore itself; a token limited to a
// namespace below it gets an error.
func DatastoreUsage(ctx context.Context, target *db.BackupTarget) (*pbs.Usage, error) {
	var u pbs.Usage
	if err := getPBS(ctx, target, "/api2/json/admin/datastore/"+url.PathEscape(target.Datastore)+"/status", nil, &u); err != nil {
		return nil, fmt.Errorf("datastore status: %w", err)
	}
	if u.Total <= 0 {
		return nil, errors.New("datastore status: PBS reported no size")
	}
	return &u, nil
}

// getPBS reads one PBS API resource as the target's token into data
func getPBS(ctx context.Context, target *db.BackupTarget, path string, query url.Values, data any) error {
	addr, err := pbsAddr(target.Endpoint)
	if err != nil {
		return err
	}
	host, _, _ := net.SplitHostPort(addr)
	tlsCfg, err := tlsConfigFor(target, host)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+addr+path, nil)
	if err != nil {
		return err
	}
	req.URL.RawQuery = query.Encode()
	req.Header.Set("Authorization", pbs.AuthorizationHeader(target.AuthToken))
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("asking PBS %s: %w", addr, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("PBS answered %s: %s", resp.Status, truncate(string(body), 200))
	}
	envelope := struct {
		Data any `json:"data"`
	}{Data: data}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return fmt.Errorf("PBS answer is not the expected JSON: %w", err)
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
