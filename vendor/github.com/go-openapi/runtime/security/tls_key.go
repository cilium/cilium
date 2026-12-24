// SPDX-FileCopyrightText: Copyright 2015-2025 go-swagger maintainers
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"crypto/tls"
	"encoding/pem"
	stderrors "errors"
	"fmt"
	"os"
	"strings"

	"github.com/go-openapi/runtime/internal/pkcs8"
)

const (
	pemEncryptedKey = "ENCRYPTED PRIVATE KEY"
	pemKey          = "PRIVATE KEY"

	convertKey = "openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -in old.key -out new.key"
)

var errKeyPassphraseRequired = stderrors.New("tls: the private key is encrypted: a passphrase is required")

// LoadX509KeyPair reads a certificate and its private key from PEM files, like [tls.LoadX509KeyPair]. The private key may
// be encrypted with a passphrase.
//
// See [X509KeyPair] for the encryptions it supports.
func LoadX509KeyPair(certFile, keyFile string, passphrase []byte) (tls.Certificate, error) {
	certPEM, err := os.ReadFile(certFile)
	if err != nil {
		return tls.Certificate{}, err
	}

	keyPEM, err := os.ReadFile(keyFile)
	if err != nil {
		return tls.Certificate{}, err
	}

	return X509KeyPair(certPEM, keyPEM, passphrase)
}

// X509KeyPair parses a certificate and its private key from PEM data, like [tls.X509KeyPair]. The private key may be
// encrypted with a passphrase. The passphrase is ignored when the key is not encrypted.
//
// It supports encrypted PKCS#8 keys ("BEGIN ENCRYPTED PRIVATE KEY") with PBKDF2 (HMAC-SHA-256, SHA-384 or SHA-512) and AES-CBC.
// It returns an error for older encryptions. To convert a key:
//
//	openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -in old.key -out new.key
func X509KeyPair(certPEM, keyPEM, passphrase []byte) (tls.Certificate, error) {
	keyPEM, err := decryptKeyPEM(keyPEM, passphrase)
	if err != nil {
		return tls.Certificate{}, err
	}

	return tls.X509KeyPair(certPEM, keyPEM)
}

// decryptKeyPEM returns keyPEM when its private key is not encrypted, or the decrypted key.
//
// Like [tls.X509KeyPair], it uses the first private key and skips the other blocks.
func decryptKeyPEM(keyPEM, passphrase []byte) ([]byte, error) {
	for rest := keyPEM; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)

		switch {
		case block == nil:
			return keyPEM, nil // tls.X509KeyPair returns the error
		case block.Type == pemEncryptedKey:
			if len(passphrase) == 0 {
				return nil, errKeyPassphraseRequired
			}
			der, err := pkcs8.Decrypt(block.Bytes, passphrase)
			if stderrors.Is(err, pkcs8.ErrUnsupported) {
				return nil, fmt.Errorf("tls: %w. Convert the key with: %s", err, convertKey)
			}
			if err != nil {
				return nil, fmt.Errorf("tls: %w", err)
			}

			return pem.EncodeToMemory(&pem.Block{Type: pemKey, Bytes: der}), nil
		case strings.HasSuffix(block.Type, pemKey):
			if strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
				return nil, fmt.Errorf("tls: %w: the old PEM encryption. Convert the key with: %s", pkcs8.ErrUnsupported, convertKey)
			}

			return keyPEM, nil
		}
	}
}
