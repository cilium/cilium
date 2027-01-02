// SPDX-FileCopyrightText: Copyright 2015-2025 go-swagger maintainers
// SPDX-License-Identifier: Apache-2.0

// Package pkcs8 decrypts PKCS#8 private keys that are encrypted with a passphrase.
//
// It supports PBES2 (RFC 8018) with PBKDF2 (HMAC-SHA-256, SHA-384 or SHA-512) and AES-CBC.
//
// The standard library does not support these keys yet: see https://github.com/golang/go/issues/8860.
// Remove this package when it does.
package pkcs8

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"hash"
)

// maxIterations bounds the time spent to derive the key. OWASP recommends 600,000 iterations for SHA-256.
const maxIterations = 10_000_000

// Object identifiers. They are assigned permanently.
//
//nolint:gochecknoglobals // these are constants
var (
	// RFC 8018, appendix C: https://www.rfc-editor.org/rfc/rfc8018#appendix-C
	oidPBES2          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidHMACWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 10}
	oidHMACWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 11}

	// NIST: https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration
	oidAES128CBC = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidAES192CBC = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAES256CBC = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

var (
	// ErrPassphrase is the error for a passphrase that does not decrypt the key.
	ErrPassphrase = errors.New("cannot decrypt the private key: wrong passphrase, or corrupted key")

	// ErrUnsupported is the error for an encryption that this package does not support.
	ErrUnsupported = errors.New("unsupported encryption of the private key")

	errFormat = errors.New("invalid encrypted private key")
)

// encryptedPrivateKeyInfo is defined by PKCS#8 (RFC 5958).
type encryptedPrivateKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	Data      []byte
}

// pbes2Params is defined by RFC 8018, appendix A.4.
type pbes2Params struct {
	KeyDerivation pkix.AlgorithmIdentifier
	Encryption    pkix.AlgorithmIdentifier
}

// pbkdf2Params is defined by RFC 8018, appendix A.2. The default PRF is HMAC-SHA1.
type pbkdf2Params struct {
	Salt       []byte
	Iterations int
	KeyLength  int                      `asn1:"optional"`
	PRF        pkix.AlgorithmIdentifier `asn1:"optional"`
}

// Decrypt decrypts a DER-encoded EncryptedPrivateKeyInfo, and returns the PKCS#8 private key in DER.
//
// It returns [ErrPassphrase] when the passphrase is wrong, and [ErrUnsupported] for an encryption that it does not support.
func Decrypt(der, passphrase []byte) ([]byte, error) {
	var info encryptedPrivateKeyInfo
	if err := unmarshal(der, &info); err != nil {
		return nil, err
	}
	if !info.Algorithm.Algorithm.Equal(oidPBES2) {
		return nil, unsupported("algorithm " + info.Algorithm.Algorithm.String())
	}

	var params pbes2Params
	if err := unmarshal(info.Algorithm.Parameters.FullBytes, &params); err != nil {
		return nil, err
	}

	var keySize int
	switch cipherID := params.Encryption.Algorithm; {
	case cipherID.Equal(oidAES128CBC):
		keySize = 16
	case cipherID.Equal(oidAES192CBC):
		keySize = 24
	case cipherID.Equal(oidAES256CBC):
		keySize = 32
	default:
		return nil, unsupported("cipher " + cipherID.String())
	}

	var iv []byte
	if err := unmarshal(params.Encryption.Parameters.FullBytes, &iv); err != nil {
		return nil, err
	}
	if len(iv) != aes.BlockSize || len(info.Data) == 0 || len(info.Data)%aes.BlockSize != 0 {
		return nil, errFormat
	}

	key, err := deriveKey(params.KeyDerivation, passphrase, keySize)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	plain := make([]byte, len(info.Data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, info.Data)

	padding := int(plain[len(plain)-1])
	if padding == 0 || padding > aes.BlockSize ||
		!bytes.HasSuffix(plain, bytes.Repeat([]byte{byte(padding)}, padding)) {
		return nil, ErrPassphrase
	}
	plain = plain[:len(plain)-padding]

	// a wrong passphrase gives a valid padding once in 256
	if _, err := x509.ParsePKCS8PrivateKey(plain); err != nil {
		return nil, ErrPassphrase
	}

	return plain, nil
}

func deriveKey(algorithm pkix.AlgorithmIdentifier, passphrase []byte, size int) ([]byte, error) {
	if !algorithm.Algorithm.Equal(oidPBKDF2) {
		return nil, unsupported("key derivation " + algorithm.Algorithm.String())
	}

	var params pbkdf2Params
	if err := unmarshal(algorithm.Parameters.FullBytes, &params); err != nil {
		return nil, err
	}
	if params.Iterations < 1 || params.Iterations > maxIterations || params.KeyLength != 0 && params.KeyLength != size {
		return nil, errFormat
	}

	var newHash func() hash.Hash
	switch prf := params.PRF.Algorithm; {
	case len(prf) == 0:
		return nil, unsupported("key derivation with HMAC-SHA1")
	case prf.Equal(oidHMACWithSHA256):
		newHash = sha256.New
	case prf.Equal(oidHMACWithSHA384):
		newHash = sha512.New384
	case prf.Equal(oidHMACWithSHA512):
		newHash = sha512.New
	default:
		return nil, unsupported("key derivation with " + prf.String())
	}

	return pbkdf2.Key(newHash, string(passphrase), params.Salt, params.Iterations, size)
}

// unmarshal parses a DER value without trailing data.
func unmarshal(der []byte, value any) error {
	rest, err := asn1.Unmarshal(der, value)
	if err != nil {
		return fmt.Errorf("%w: %w", errFormat, err)
	}
	if len(rest) > 0 {
		return errFormat
	}

	return nil
}

func unsupported(what string) error {
	return fmt.Errorf("%w: %s", ErrUnsupported, what)
}
