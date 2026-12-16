package destinations

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"time"

	"github.com/google/uuid"
)

var b64url = base64.RawURLEncoding

func parseRSAPrivateKey(pemText string) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("private key is not PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		if rk, ok := k.(*rsa.PrivateKey); ok {
			return rk, nil
		}
		return nil, errors.New("private key is not an RSA key")
	}
	return x509.ParsePKCS1PrivateKey(block.Bytes)
}

// signJWTRS256 signs a JWT with RS256. header entries are added to {"alg":"RS256","typ":"JWT"}.
func signJWTRS256(header, claims map[string]any, privateKeyPEM string) (string, error) {
	key, err := parseRSAPrivateKey(privateKeyPEM)
	if err != nil {
		return "", err
	}
	h := map[string]any{"alg": "RS256", "typ": "JWT"}
	for k, v := range header {
		h[k] = v
	}
	input := b64url.EncodeToString(marshalJSON(h)) + "." + b64url.EncodeToString(marshalJSON(claims))
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return input + "." + b64url.EncodeToString(sig), nil
}

// entraClientAssertion is the Entra ID certificate credential: a client assertion JWT whose header carries
// the certificate thumbprint. Works the same in commercial, GCC High, DoD and China clouds.
func entraClientAssertion(clientID, tokenURL, certificatePEM, privateKeyPEM string) (string, error) {
	block, _ := pem.Decode([]byte(certificatePEM))
	if block == nil {
		return "", errors.New("certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	s1 := sha1.Sum(cert.Raw)
	s256 := sha256.Sum256(cert.Raw)
	now := time.Now().Unix()
	return signJWTRS256(
		map[string]any{"x5t": b64url.EncodeToString(s1[:]), "x5t#S256": b64url.EncodeToString(s256[:])},
		map[string]any{"aud": tokenURL, "iss": clientID, "sub": clientID, "jti": uuid.NewString(), "nbf": now - 60, "iat": now, "exp": now + 600},
		privateKeyPEM,
	)
}
