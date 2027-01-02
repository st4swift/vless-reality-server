package main

import (
	"crypto/ecdh"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/xtls/reality"
)

type UserConfig struct {
	Name    string `json:"name"`
	UUID    string `json:"uuid"`
	ShortID string `json:"short_id,omitempty"`
}

type Config struct {
	Listen         string       `json:"listen"`
	Users          []UserConfig `json:"users,omitempty"`
	UUIDs          []string     `json:"uuids,omitempty"` // legacy single-list compatibility
	PrivateKey     string       `json:"private_key"`
	MLDSA65Seed    string       `json:"mldsa65_seed,omitempty"`
	Dest           string       `json:"dest"`
	ServerNames    []string     `json:"server_names"`
	ShortIDs       []string     `json:"short_ids"`
	MaxTimeDiffMs  int64        `json:"max_time_diff_ms"`
	BlockPrivateIP bool         `json:"block_private_ip"`
	DomainStrategy string       `json:"domain_strategy,omitempty"`
	Debug          bool         `json:"debug"`
}

type RuntimeUser struct {
	Name         string
	UUID         [16]byte
	HasShortID   bool
	BoundShortID [8]byte
}

type RuntimeConfig struct {
	Raw            Config
	AllowedUsers   map[[16]byte]RuntimeUser
	RealityConfig  *reality.Config
	BlockPrivateIP bool
	DomainStrategy string
	Debug          bool
}

func ReadConfigFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	cfg := &Config{
		Listen:         ":443",
		MaxTimeDiffMs:  60000,
		BlockPrivateIP: true,
		DomainStrategy: "prefer_ipv4",
	}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config JSON: %w", err)
	}
	return cfg, nil
}

func WriteConfigFile(path string, cfg *Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0640); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func LoadConfig(path string) (*RuntimeConfig, error) {
	cfg, err := ReadConfigFile(path)
	if err != nil {
		return nil, err
	}

	if cfg.Listen == "" {
		return nil, errors.New("config: listen is required")
	}
	if len(cfg.Users) == 0 && len(cfg.UUIDs) == 0 {
		return nil, errors.New("config: at least one user or uuid is required")
	}
	if cfg.Dest == "" {
		return nil, errors.New("config: dest (e.g. www.microsoft.com:443) is required")
	}
	if len(cfg.ServerNames) == 0 {
		return nil, errors.New("config: at least one server_name is required")
	}
	if cfg.PrivateKey == "" {
		return nil, errors.New("config: private_key is required (run 'vless-server keygen')")
	}

	allowedUsers := make(map[[16]byte]RuntimeUser)
	shortIDs := make(map[[8]byte]bool)

	for _, sidStr := range cfg.ShortIDs {
		sid, err := parseShortID(sidStr)
		if err != nil {
			return nil, fmt.Errorf("invalid short_id %q: %w", sidStr, err)
		}
		shortIDs[sid] = true
	}

	// Load named multi-user entries (recommended)
	for i, uc := range cfg.Users {
		u, err := parseUUID(uc.UUID)
		if err != nil {
			return nil, fmt.Errorf("invalid users[%d] (%s) uuid %q: %w", i, uc.Name, uc.UUID, err)
		}
		name := strings.TrimSpace(uc.Name)
		if name == "" {
			name = fmt.Sprintf("user-%d", i+1)
		}
		ru := RuntimeUser{Name: name, UUID: u}
		if strings.TrimSpace(uc.ShortID) != "" {
			sid, err := parseShortID(uc.ShortID)
			if err != nil {
				return nil, fmt.Errorf("invalid users[%d] (%s) short_id %q: %w", i, name, uc.ShortID, err)
			}
			ru.HasShortID = true
			ru.BoundShortID = sid
			shortIDs[sid] = true
		}
		allowedUsers[u] = ru
	}

	// Backward compatibility with legacy "uuids" array
	for i, s := range cfg.UUIDs {
		u, err := parseUUID(s)
		if err != nil {
			return nil, fmt.Errorf("invalid uuid %q: %w", s, err)
		}
		if _, exists := allowedUsers[u]; !exists {
			allowedUsers[u] = RuntimeUser{
				Name: fmt.Sprintf("legacy-%d", i+1),
				UUID: u,
			}
		}
	}

	if len(shortIDs) == 0 {
		shortIDs[[8]byte{}] = true
	}

	privBytes, err := decodeBase64Key(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("invalid private_key: %w", err)
	}
	privKey, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return nil, fmt.Errorf("create x25519 private key: %w", err)
	}

	var mldsaKey *mldsa.PrivateKey
	if strings.TrimSpace(cfg.MLDSA65Seed) != "" {
		seedBytes, err := decodeBase64Key(cfg.MLDSA65Seed)
		if err != nil {
			return nil, fmt.Errorf("invalid mldsa65_seed: %w", err)
		}
		mldsaKey, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), seedBytes)
		if err != nil {
			return nil, fmt.Errorf("create mldsa65 private key: %w", err)
		}
	}

	serverNames := make(map[string]bool, len(cfg.ServerNames))
	for _, sn := range cfg.ServerNames {
		sn = strings.TrimSpace(sn)
		if sn != "" {
			serverNames[sn] = true
		}
	}

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}

	realityCfg := &reality.Config{
		DialContext:            dialer.DialContext,
		Show:                   cfg.Debug,
		Type:                   "tcp",
		Dest:                   cfg.Dest,
		ServerNames:            serverNames,
		PrivateKey:             privKey,
		Mldsa65Key:             mldsaKey,
		MaxTimeDiff:            time.Duration(cfg.MaxTimeDiffMs) * time.Millisecond,
		ShortIds:               shortIDs,
		NextProtos:             nil,
		SessionTicketsDisabled: true,
	}

	domainStrategy := strings.ToLower(strings.TrimSpace(cfg.DomainStrategy))
	if domainStrategy == "" {
		domainStrategy = "prefer_ipv4"
	}
	switch domainStrategy {
	case "prefer_ipv4", "ipv4_only", "prefer_ipv6", "as_is":
	default:
		return nil, fmt.Errorf("config: invalid domain_strategy %q (expected prefer_ipv4, ipv4_only, prefer_ipv6, or as_is)", cfg.DomainStrategy)
	}

	return &RuntimeConfig{
		Raw:            *cfg,
		AllowedUsers:   allowedUsers,
		RealityConfig:  realityCfg,
		BlockPrivateIP: cfg.BlockPrivateIP,
		DomainStrategy: domainStrategy,
		Debug:          cfg.Debug,
	}, nil
}

func parseUUID(s string) ([16]byte, error) {
	var out [16]byte
	cleaned := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(cleaned) != 32 {
		return out, errors.New("must be 32 hex chars (standard UUID format)")
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	return out, nil
}

func parseShortID(s string) ([8]byte, error) {
	var out [8]byte
	s = strings.TrimSpace(s)
	if s == "" {
		return out, nil
	}
	if len(s) > 16 || len(s)%2 != 0 {
		return out, errors.New("must be an even number of hex chars, max 16")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	return out, nil
}

func decodeBase64Key(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.URLEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("expected 32-byte base64url/base64 encoded X25519 key")
}
