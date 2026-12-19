package feeds

import (
	"en-horatius/internal/config"
	"fmt"
	"strconv"
	"strings"
)

const AcceptedStatus = "Provider addresses accepted."

func ApprovalReady(cfg config.Config, status map[string]string) error {
	if !cfg.AIEnabled || len(cfg.ApprovedAI) == 0 || !strings.HasPrefix(status["ai_sync"], "cycle complete:") {
		return fmt.Errorf("A current synchronisation cycle with approved feeds is required.")
	}
	for id := range cfg.ApprovedAI {
		if status["feed."+id+".health"] != AcceptedStatus {
			return fmt.Errorf("Provider %s has not passed the current synchronisation cycle.", id)
		}
	}
	count, err := strconv.Atoi(status["firewall_policy_prefixes"])
	if err != nil || count <= 0 || status["firewall_policy_prefixes"] != status["ai_eligible_prefixes"] {
		return fmt.Errorf("The submitted policy does not match the eligible prefix count.")
	}
	return nil
}
