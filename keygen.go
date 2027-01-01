package main

import (
	"crypto/ecdh"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// runKeygen generates a fresh UUIDv4, X25519 REALITY keypair, ML-DSA-65 keypair (FIPS 204), and 8-byte ShortID.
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

	mldsaPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return err
	}
	mldsaSeedB64 := base64.RawURLEncoding.EncodeToString(mldsaPriv.Bytes())
	mldsaVerifyB64 := base64.RawURLEncoding.EncodeToString(mldsaPriv.PublicKey().Bytes())

	var sid [8]byte
	if _, err := rand.Read(sid[:]); err != nil {
		return err
	}
	sidHex := hex.EncodeToString(sid[:])

	fmt.Println("=== VLESS + REALITY + Vision Key Material ===")
	fmt.Printf("UUID          : %s\n", uuidStr)
	fmt.Printf("PrivateKey    : %s   (server config.json: private_key)\n", privB64)
	fmt.Printf("PublicKey     : %s   (client: pbk / public_key)\n", pubB64)
	fmt.Printf("ShortID       : %s\n", sidHex)
	fmt.Printf("MLDSA65Seed   : %s   (optional, server config.json: mldsa65_seed)\n", mldsaSeedB64)
	fmt.Printf("MLDSA65Verify : %s   (optional, client: pqv / mldsa65_verify)\n", mldsaVerifyB64)
	fmt.Println()
	fmt.Println("Example VLESS URI (with ML-DSA-65 pqv; replace YOUR_VPS_IP and SNI):")
	fmt.Printf("vless://%s@YOUR_VPS_IP:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=%s&sid=%s&pqv=%s&type=tcp#Debian13-REALITY\n",
		uuidStr, pubB64, sidHex, mldsaVerifyB64)
	return nil
}

// runMLDSA65 generates a new ML-DSA-65 seed + verify keypair, or derives verify key from an existing seed.
func runMLDSA65(existingSeed string) error {
	var sk *mldsa.PrivateKey
	var err error
	if existingSeed != "" {
		seedBytes, decErr := decodeBase64Key(existingSeed)
		if decErr != nil {
			return decErr
		}
		sk, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), seedBytes)
	} else {
		sk, err = mldsa.GenerateKey(mldsa.MLDSA65())
	}
	if err != nil {
		return err
	}
	fmt.Printf("MLDSA65Seed   : %s\n", base64.RawURLEncoding.EncodeToString(sk.Bytes()))
	fmt.Printf("MLDSA65Verify : %s\n", base64.RawURLEncoding.EncodeToString(sk.PublicKey().Bytes()))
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
