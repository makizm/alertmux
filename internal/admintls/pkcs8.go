package admintls

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"hash"

	"golang.org/x/crypto/scrypt"
)

// Password-protected PKCS#8 keys (EncryptedPrivateKeyInfo, RFC 5958), which Go's crypto/x509 doesn't read. The key is
// encrypted with PBES2, or by older tools with PBES1 (both RFC 8018).

var (
	oidPBEWithMD5AndDES  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 3}
	oidPBEWithSHA1AndDES = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 10}
	oidPBES2             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}

	oidPBKDF2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidScrypt     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11591, 4, 11}
	oidHMACSHA1   = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 7}
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACSHA384 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACSHA512 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}

	oidDESEDE3CBC = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	oidAES128CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

var (
	errWrongPassword = errors.New("wrong password")
	errKeyEncryption = errors.New("unsupported encryption")
)

// Limits on the work a key file can ask for.
const (
	maxIterations   = 10_000_000
	maxScryptMemory = 256 << 20
	maxScryptP      = 16
)

type encryptedKey struct {
	Algo pkix.AlgorithmIdentifier
	Data []byte
}

type pbes1Params struct {
	Salt       []byte
	Iterations int
}

type pbes2Params struct {
	KDF    pkix.AlgorithmIdentifier
	Cipher pkix.AlgorithmIdentifier
}

type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}

type scryptParams struct {
	Salt      []byte
	N, R, P   int
	KeyLength int `asn1:"optional"`
}

// parseEncryptedKey reads the outer structure of an encrypted PKCS#8 key. ok is false for anything else.
func parseEncryptedKey(der []byte) (k encryptedKey, ok bool) {
	_, err := asn1.Unmarshal(der, &k)
	return k, err == nil
}

// decrypt returns the PKCS#8 key inside. The error is errWrongPassword or errKeyEncryption.
func (k encryptedKey) decrypt(password string) ([]byte, error) {
	var block cipher.Block
	var iv []byte
	var err error
	switch {
	case k.Algo.Algorithm.Equal(oidPBES2):
		block, iv, err = pbes2(k.Algo.Parameters.FullBytes, password)
	case k.Algo.Algorithm.Equal(oidPBEWithMD5AndDES):
		block, iv, err = pbes1(k.Algo.Parameters.FullBytes, password, md5.New())
	case k.Algo.Algorithm.Equal(oidPBEWithSHA1AndDES):
		block, iv, err = pbes1(k.Algo.Parameters.FullBytes, password, sha1.New())
	default:
		err = errKeyEncryption
	}
	if err != nil {
		return nil, err
	}
	size := block.BlockSize()
	if len(iv) != size || len(k.Data) == 0 || len(k.Data)%size != 0 {
		return nil, errKeyEncryption
	}
	out := make([]byte, len(k.Data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, k.Data)
	n := int(out[len(out)-1])
	if n < 1 || n > size || !bytes.Equal(out[len(out)-n:], bytes.Repeat([]byte{byte(n)}, n)) {
		return nil, errWrongPassword
	}
	out = out[:len(out)-n]
	if !isSequence(out) {
		return nil, errWrongPassword
	}
	return out, nil
}

// isSequence reports whether der is one DER sequence, as every decrypted key is. One wrong password in 256 leaves
// valid padding by chance, but not this.
func isSequence(der []byte) bool {
	var seq asn1.RawValue
	rest, err := asn1.Unmarshal(der, &seq)
	return err == nil && len(rest) == 0 && seq.Tag == asn1.TagSequence
}

// pbes1 derives the DES key and IV with PBKDF1: T1 = Hash(P || S), Ti = Hash(Ti-1); the key is the first 8 bytes, the
// IV the next 8. macOS's openssl (LibreSSL) still writes this by default.
func pbes1(params []byte, password string, h hash.Hash) (cipher.Block, []byte, error) {
	var p pbes1Params
	if _, err := asn1.Unmarshal(params, &p); err != nil || p.Iterations < 1 || p.Iterations > maxIterations {
		return nil, nil, errKeyEncryption
	}
	dk := append([]byte(password), p.Salt...)
	for range p.Iterations {
		h.Reset()
		h.Write(dk)
		dk = h.Sum(dk[:0])
	}
	block, err := des.NewCipher(dk[:8])
	return block, dk[8:16], err
}

func pbes2(params []byte, password string) (cipher.Block, []byte, error) {
	var p pbes2Params
	if _, err := asn1.Unmarshal(params, &p); err != nil {
		return nil, nil, errKeyEncryption
	}
	newCipher, size := aes.NewCipher, 0
	switch c := p.Cipher.Algorithm; {
	case c.Equal(oidAES128CBC):
		size = 16
	case c.Equal(oidAES192CBC):
		size = 24
	case c.Equal(oidAES256CBC):
		size = 32
	case c.Equal(oidDESEDE3CBC):
		newCipher, size = des.NewTripleDESCipher, 24
	default:
		return nil, nil, errKeyEncryption
	}
	var iv []byte
	if _, err := asn1.Unmarshal(p.Cipher.Parameters.FullBytes, &iv); err != nil {
		return nil, nil, errKeyEncryption
	}
	key, err := deriveKey(p.KDF, password, size)
	if err != nil {
		return nil, nil, errKeyEncryption
	}
	block, err := newCipher(key)
	return block, iv, err
}

func deriveKey(kdf pkix.AlgorithmIdentifier, password string, size int) ([]byte, error) {
	switch {
	case kdf.Algorithm.Equal(oidPBKDF2):
		var p pbkdf2Params
		if _, err := asn1.Unmarshal(kdf.Parameters.FullBytes, &p); err != nil {
			return nil, err
		}
		if p.Iterations < 1 || p.Iterations > maxIterations {
			return nil, errKeyEncryption
		}
		var h func() hash.Hash
		switch prf := p.PRF.Algorithm; {
		case len(prf) == 0 || prf.Equal(oidHMACSHA1): // SHA-1 is the default, left out of the file
			h = sha1.New
		case prf.Equal(oidHMACSHA256):
			h = sha256.New
		case prf.Equal(oidHMACSHA384):
			h = sha512.New384
		case prf.Equal(oidHMACSHA512):
			h = sha512.New
		default:
			return nil, errKeyEncryption
		}
		return pbkdf2.Key(h, password, p.Salt, p.Iterations, size)
	case kdf.Algorithm.Equal(oidScrypt):
		var p scryptParams
		if _, err := asn1.Unmarshal(kdf.Parameters.FullBytes, &p); err != nil {
			return nil, err
		}
		if p.N < 2 || p.R < 1 || p.P < 1 || p.P > maxScryptP || p.N > maxScryptMemory/128/p.R {
			return nil, errKeyEncryption
		}
		return scrypt.Key([]byte(password), p.Salt, p.N, p.R, p.P, size)
	}
	return nil, errKeyEncryption
}
