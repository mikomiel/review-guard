package github

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strconv"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
)

const minRSABitLen = 2048

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

type jwtClaims struct {
	Iat int64  `json:"iat"`
	Exp int64  `json:"exp"`
	Iss string `json:"iss"`
}

func parseRSAPrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	trimmed := bytes.TrimSpace(pemBytes)
	if len(trimmed) == 0 {
		return nil, contract.NewRefusal(contract.RefusalAppKeyMissing, "GitHub App private key is empty")
	}

	block, rest := pem.Decode(trimmed)
	if block == nil {
		return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, "GitHub App private key is not valid PEM")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, "GitHub App private key PEM must contain a single block")
	}
	if strings.Contains(strings.ToUpper(block.Headers["Proc-Type"]), "ENCRYPTED") || block.Headers["DEK-Info"] != "" {
		return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, "encrypted PEM private keys are not supported")
	}

	var rsaKey *rsa.PrivateKey
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err != nil {
			return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, "invalid PKCS#1 RSA private key")
		}
		rsaKey = key
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, "invalid PKCS#8 private key")
		}
		key, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, "GitHub App private key must be an RSA key")
		}
		rsaKey = key
	default:
		return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, "unsupported PEM private key block type")
	}

	if rsaKey.N == nil || rsaKey.N.BitLen() < minRSABitLen {
		return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, "GitHub App RSA private key must be at least 2048 bits")
	}
	if err := rsaKey.Validate(); err != nil {
		return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, "GitHub App RSA private key validation failed")
	}
	return rsaKey, nil
}

func signAppJWT(appID int64, key *rsa.PrivateKey, now time.Time) (string, error) {
	if appID <= 0 {
		return "", contract.NewRefusal(contract.RefusalConfigInvalid, "forge.github.app_id must be positive")
	}
	if key == nil {
		return "", contract.NewRefusal(contract.RefusalAppKeyInvalid, "GitHub App RSA private key is nil")
	}

	headerJSON, err := contract.MarshalDeterministicJSON(jwtHeader{Alg: "RS256", Typ: "JWT"})
	if err != nil {
		return "", contract.WrapRefusal(contract.RefusalAppKeyInvalid, "encode JWT header", err)
	}
	claimsJSON, err := contract.MarshalDeterministicJSON(jwtClaims{
		Iat: now.Add(-60 * time.Second).Unix(),
		Exp: now.Add(540 * time.Second).Unix(),
		Iss: strconv.FormatInt(appID, 10),
	})
	if err != nil {
		return "", contract.WrapRefusal(contract.RefusalAppKeyInvalid, "encode JWT claims", err)
	}

	enc := base64.RawURLEncoding
	signingInput := enc.EncodeToString(headerJSON) + "." + enc.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))

	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", contract.WrapRefusal(contract.RefusalAppKeyInvalid, "sign RS256 App JWT", err)
	}
	return signingInput + "." + enc.EncodeToString(sig), nil
}
