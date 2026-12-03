// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tlsvalidate

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
)

// SecretData validates TLS material selected for Envoy's certificate and CA
// Secret variants, as well as incomplete TLS-only data.
func SecretData[B ~[]byte](data map[string]B) error {
	cert, hasCert := data["tls.crt"]
	key, hasKey := data["tls.key"]
	ca, hasCA := data["ca.crt"]
	// Match k8sToEnvoySecret's Envoy variant selection: nonempty TLS material
	// takes precedence, while generic and session-ticket values take precedence
	// over empty TLS fields.
	switch {
	case len(cert) > 0 || len(key) > 0:
		if err := KeyPair(cert, key); err != nil {
			return fmt.Errorf("tls.crt and tls.key: %w", err)
		}
		// A TLS key pair can also carry an empty optional CA field.
		if len(ca) == 0 {
			return nil
		}
	case len(ca) > 0:
		// Envoy selects a validation context when certificate and key fields are empty.
	case len(data["tls.sessionticket.key"]) > 0 || len(data["generic"]) > 0:
		return nil
	case hasCert || hasKey:
		// both are empty at this point, so KeyPair returns an error
		return fmt.Errorf("tls.crt and tls.key: %w", KeyPair(cert, key))
	case !hasCA:
		return nil
	}
	if hasCA {
		if err := CertificateBundle(ca); err != nil {
			return fmt.Errorf("ca.crt: %w", err)
		}
	}
	return nil
}

// KeyPair validates the private key, its match with the leaf certificate, and
// the encoding of the certificates in the chain.
func KeyPair(cert, key []byte) error {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return err
	}
	if len(pair.Certificate) != countCertificateBlocks(cert) {
		return errors.New("invalid certificate PEM block")
	}
	for i, der := range pair.Certificate[1:] {
		if _, err := x509.ParseCertificate(der); err != nil {
			return fmt.Errorf("certificate %d: %w", i+2, err)
		}
	}
	return nil
}

// CertificateBundle validates the encoding of every certificate in a PEM bundle.
func CertificateBundle(bundle []byte) error {
	count := 0
	for block, rest := pem.Decode(bundle); block != nil; block, rest = pem.Decode(rest) {
		if block.Type != "CERTIFICATE" {
			continue
		}
		count++
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("certificate %d: %w", count, err)
		}
	}
	if count != countCertificateBlocks(bundle) {
		return errors.New("invalid certificate PEM block")
	}
	if count == 0 {
		return errors.New("no certificate PEM blocks found")
	}
	return nil
}

// pem.Decode skips malformed blocks when it can find a later valid block.
func countCertificateBlocks(bundle []byte) int {
	const begin = "-----BEGIN CERTIFICATE-----"
	count := bytes.Count(bundle, []byte("\n"+begin))
	if bytes.HasPrefix(bundle, []byte(begin)) {
		count++
	}
	return count
}
