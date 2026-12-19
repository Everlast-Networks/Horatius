package gen2

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"en-horatius/internal/gen2/forest"
	"en-horatius/internal/modelid"
)

const Agent = "horatius-agent"

func readCandidate(path string, installed bool) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 10_000_000 || installed && (st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != 0) {
		return nil, invalid()
	}
	raw, err := io.ReadAll(io.LimitReader(file, 10_000_001))
	if err != nil || len(raw) > 10_000_000 {
		return nil, invalid()
	}
	return raw, nil
}

func candidate(raw []byte) (*Engine, error) {
	engine := New()
	if model, err := Load(raw, sha256.Sum256(raw)); err == nil {
		engine.models[model.Kind()] = model
		engine.external = model.Kind()
		return engine, nil
	}
	model, err := forest.Parse(raw)
	if err != nil {
		return nil, err
	}
	delete(engine.models, Browser)
	engine.agent = model
	return engine, nil
}

func FromFile(path, pin string) (*Engine, error) {
	raw, err := readCandidate(path, false)
	if err != nil {
		return nil, err
	}
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != pin {
		return nil, invalid()
	}
	return candidate(raw)
}

func secureDirectory(dir string) bool {
	st, err := os.Lstat(dir)
	return err == nil && st.IsDir() && st.Mode().Perm()&0022 == 0 && st.Sys().(*syscall.Stat_t).Uid == 0
}

func Selected(id string) (*Engine, error) {
	if id == "v2" {
		return New(), nil
	}
	name, pin, ok := strings.Cut(id, "@")
	if !ok || !modelid.Valid(id) || !secureDirectory(modelid.Directory) {
		return nil, invalid()
	}
	raw, err := readCandidate(filepath.Join(modelid.Directory, name), true)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != pin {
		return nil, invalid()
	}
	return candidate(raw)
}

func Discover(dir string) ([]string, []string, error) {
	installed := dir == modelid.Directory
	if installed && !secureDirectory(dir) {
		return nil, nil, invalid()
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	var ids, rejected []string
	for _, entry := range entries {
		name := entry.Name()
		if !modelid.Filename(name) {
			continue
		}
		raw, err := readCandidate(filepath.Join(dir, name), installed)
		if err == nil {
			_, err = candidate(raw)
		}
		if err != nil {
			rejected = append(rejected, name)
			continue
		}
		ids = append(ids, fmt.Sprintf("%s@%x", name, sha256.Sum256(raw)))
	}
	return ids, rejected, nil
}

func Prepare(data []byte) (Batch, error) {
	var window struct {
		WindowID string           `json:"window_id"`
		SourceIP string           `json:"source_ip"`
		Scope    Scope            `json:"scope"`
		Complete bool             `json:"complete"`
		End      int64            `json:"end_ms"`
		Requests []forest.Request `json:"requests"`
	}
	if len(data) > 131072 || !utf8.Valid(data) || !uniqueFields(json.NewDecoder(bytes.NewReader(data)), 0) {
		return Batch{}, invalid()
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&window) != nil || decoder.Decode(new(any)) != io.EOF || !validScope(window.Scope) || !window.Complete || strings.TrimSpace(window.WindowID) == "" || len(window.WindowID) > 128 {
		return Batch{}, fmt.Errorf("invalid session envelope")
	}
	featureVector := forest.Window(window.Requests, window.End)
	addr, err := netip.ParseAddr(window.SourceIP)
	if featureVector == nil || err != nil || addr.Zone() != "" || window.Requests[19].Millis != window.End {
		return Batch{}, fmt.Errorf("expected 20 consecutive requests from one verified session and origin")
	}
	return Batch{WindowID: window.WindowID, SourceIP: window.SourceIP, Scope: window.Scope, Start: window.Requests[0].Millis, End: window.End, Complete: true, Kind: Agent, Agent: featureVector}, nil
}
