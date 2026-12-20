package config

import (
	"crypto/sha256"
	"en-horatius/internal/blocklist"
	"encoding/json"
	"fmt"
)

func (cfg Config) Fingerprint() string {
	data, err := json.Marshal(cfg)
	if err != nil {
		return ""
	}
	if cfg.Extended != "" && cfg.Extended != blocklist.None {
		data = append(data, blocklist.Fingerprint()...)
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
