package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// runKeygen generates a fresh UUIDv4, X25519 REALITY keypair, and 8-byte ShortID.
func runKeygen() error {
	var u [16]byte
	if _, err := rand.Read(u[:]); err != nil {
		return err
	}
	// RFC 4122 version 4 UUID bits
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	uuidStr := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())

	var sid [8]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return err
	}
	sidHex := hex.EncodeToString(sid[:])

	fmt.Println("=== VLESS + REALITY + Vision Key Material ===")
	fmt.Printf("UUID        : %s\n", uuidStr)
	fmt.Printf("PrivateKey  : %s   (fill into server config.json)\n", privB64)
	fmt.Printf("PublicKey   : %s   (fill into client pbk / password)\n", pubB64)
	fmt.Printf("ShortID     : %s\n", sidHex)
	fmt.Println()
	fmt.Println("Example VLESS URI (replace YOUR_VPS_IP and SNI):")
	fmt.Printf("vless://%s@YOUR_VPS_IP:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=%s&sid=%s&type=tcp#Debian13-REALITY\n",
		uuidStr, pubB64, sidHex)
	return nil
}

// runPubkey prints the X25519 public key corresponding to a base64url private key.
func runPubkey(privB64 string) error {
	privBytes, err := decodeBase64Key(privB64)
	if err != nil {
		return err
	}
	priv, err := ecdh.X25519().NewPrivateKey(privBytes)
	if err != nil {
		return err
	}
	fmt.Println(base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()))
	return nil
}
