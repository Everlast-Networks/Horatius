package discover

import (
	"encoding/json"
	"time"
)

func Snapshot(rows [][]string) ([]Service, error) {
	values := map[string]string{}
	for _, row := range rows {
		if len(row) == 2 {
			values[row[0]] = row[1]
		}
	}
	var out []Service
	if raw := values["services"]; raw != "" {
		if err := json.Unmarshal([]byte(raw), &out); err != nil {
			return nil, err
		}
	}
	for index := range out {
		if out[index].Name == "nftables" {
			if values["status"] == "stopped" {
				out[index].Status = "Horatius is stopped. Firewall rules may remain. Check the firewall before making changes."
			} else if timestamp, err := time.Parse(time.RFC3339, values["heartbeat"]); err == nil && (time.Since(timestamp) > 2*time.Minute || timestamp.After(time.Now().Add(time.Minute))) {
				out[index].Status = "Horatius has not reported its status recently. Check whether it is running. Firewall rules may remain."
			} else if values["firewall"] != "" {
				out[index].Status = values["firewall"]
			}
		}
	}
	if at := values["services_checked_at"]; at != "" {
		out = append(out, Service{Name: "Services checked (UTC)", Status: at})
	}
	return out, nil
}
