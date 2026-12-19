package detect

import "strings"

// A narrow factual product-token subset of the MIT-licensed getarcis/well-known-bots
// corpus (Gagan CM and Arcis contributors, derived from Arcjet, Inc).
func declaredAutomation(ua string) bool {
	for _, name := range []string{"go-http-client", "uptimerobot", "statuscake", "sentryuptimebot", "zabbix", "ahrefssiteaudit", "w3c_validator"} {
		if agentToken(ua, name) {
			return true
		}
	}
	return strings.HasPrefix(ua, "curl/") || ua == "curl"
}
