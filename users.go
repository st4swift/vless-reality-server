package main

import (
	"crypto/ecdh"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"strings"
)

func generateUUIDv4() (string, error) {
	var u [16]byte
	if _, err := rand.Read(u[:]); err != nil {
		return "", err
	}
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16]), nil
}

func generateShortID() (string, error) {
	var sid [8]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(sid[:]), nil
}

func derivePubkey(privB64 string) (string, error) {
	privBytes, err := decodeBase64Key(privB64)
	if err != nil {
		return "", err
	}
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

func extractPort(listen string) string {
	if idx := strings.LastIndex(listen, ":"); idx >= 0 && idx+1 < len(listen) {
		return listen[idx+1:]
	}
	return "443"
}

func formatHostForURI(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}

func deriveMLDSA65Verify(seedB64 string) (string, error) {
	if strings.TrimSpace(seedB64) == "" {
		return "", nil
	}
	seedBytes, err := decodeBase64Key(seedB64)
	if err != nil {
		return "", err
	}
	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seedBytes)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes()), nil
}

func buildVLESSURI(uuid, host, port, sni, pbk, sid, pqv, tag string) string {
	pqvParam := ""
	if pqv != "" {
		pqvParam = "&pqv=" + pqv
	}
	return fmt.Sprintf(
		"vless://%s@%s:%s?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s%s&type=tcp#%s",
		uuid, formatHostForURI(host), port, sni, pbk, sid, pqvParam, url.PathEscape(tag),
	)
}

// runUserCLI handles: vless-server user <add|del|list> [flags]
func runUserCLI(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: vless-server user <add|del|list> -c <config.json> [-name <user>] [-ip <vps_ip>]")
	}

	sub := args[0]
	fs := flag.NewFlagSet("user "+sub, flag.ContinueOnError)
	cfgPath := fs.String("c", "/etc/vless-server/config.json", "path to config.json")
	name := fs.String("name", "", "username")
	host := fs.String("ip", "YOUR_VPS_IP", "server IP or domain for vless:// URI")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	cfg, err := ReadConfigFile(*cfgPath)
	if err != nil {
		return err
	}
	pbk, err := derivePubkey(cfg.PrivateKey)
	if err != nil {
		return err
	}
	pqv, err := deriveMLDSA65Verify(cfg.MLDSA65Seed)
	if err != nil {
		return err
	}
	port := extractPort(cfg.Listen)
	sni := ""
	if len(cfg.ServerNames) > 0 {
		sni = cfg.ServerNames[0]
	}
	defaultSID := ""
	if len(cfg.ShortIDs) > 0 {
		defaultSID = cfg.ShortIDs[0]
	}

	switch sub {
	case "add":
		uname := strings.TrimSpace(*name)
		if uname == "" {
			return errors.New("user add requires -name <username>")
		}
		for _, u := range cfg.Users {
			if strings.EqualFold(u.Name, uname) {
				return fmt.Errorf("user %q already exists", uname)
			}
		}
		uuidStr, err := generateUUIDv4()
		if err != nil {
			return err
		}
		sidStr, err := generateShortID()
		if err != nil {
			return err
		}
		cfg.Users = append(cfg.Users, UserConfig{
			Name:    uname,
			UUID:    uuidStr,
			ShortID: sidStr,
		})
		if err := WriteConfigFile(*cfgPath, cfg); err != nil {
			return err
		}
		fmt.Printf("Added user %q\n", uname)
		fmt.Printf("  UUID    : %s\n", uuidStr)
		fmt.Printf("  ShortID : %s\n", sidStr)
		fmt.Printf("  URI     : %s\n", buildVLESSURI(uuidStr, *host, port, sni, pbk, sidStr, pqv, uname))
		return nil

	case "del":
		target := strings.TrimSpace(*name)
		if target == "" {
			return errors.New("user del requires -name <username_or_uuid>")
		}
		kept := make([]UserConfig, 0, len(cfg.Users))
		removed := false
		for _, u := range cfg.Users {
			if strings.EqualFold(u.Name, target) || strings.EqualFold(u.UUID, target) {
				removed = true
				continue
			}
			kept = append(kept, u)
		}
		if !removed {
			return fmt.Errorf("user %q not found", target)
		}
		if len(kept) == 0 && len(cfg.UUIDs) == 0 {
			return errors.New("refusing to delete the last remaining user")
		}
		cfg.Users = kept
		if err := WriteConfigFile(*cfgPath, cfg); err != nil {
			return err
		}
		fmt.Printf("Deleted user %q (remaining: %d)\n", target, len(cfg.Users))
		return nil

	case "list":
		fmt.Printf("Server: %s:%s | SNI: %s | PublicKey: %s | ML-DSA-65: %v\n", *host, port, sni, pbk, pqv != "")
		if len(cfg.Users) == 0 && len(cfg.UUIDs) == 0 {
			fmt.Println("(no users configured)")
			return nil
		}
		for i, u := range cfg.Users {
			sid := u.ShortID
			if sid == "" {
				sid = defaultSID
			}
			fmt.Printf("\n[%d] %s\n", i+1, u.Name)
			fmt.Printf("    UUID    : %s\n", u.UUID)
			fmt.Printf("    ShortID : %s\n", sid)
			fmt.Printf("    URI     : %s\n", buildVLESSURI(u.UUID, *host, port, sni, pbk, sid, pqv, u.Name))
		}
		for i, uid := range cfg.UUIDs {
			tag := fmt.Sprintf("legacy-%d", i+1)
			fmt.Printf("\n[legacy-%d] %s\n", i+1, uid)
			fmt.Printf("    URI     : %s\n", buildVLESSURI(uid, *host, port, sni, pbk, defaultSID, pqv, tag))
		}
		return nil

	default:
		return fmt.Errorf("unknown user subcommand %q (expected add, del, or list)", sub)
	}
}
