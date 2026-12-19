package config

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

func (cfg Config) Fingerprint() string {
	data, err := json.Marshal(cfg)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(data))
}
