// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tlsvalidate

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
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
	// crypto/x509 has no typed negative-serial error; a substring also matches wrapped errors.
	if err != nil && strings.Contains(err.Error(), "negative serial") {
		// tls.X509KeyPair parses the first CERTIFICATE block as the leaf to
		// check the private key. Later blocks form the chain validated below.
		for remaining := cert; ; {
			block, rest := pem.Decode(remaining)
			if block == nil {
				break
			}
			if block.Type == "CERTIFICATE" {
				if normalized, ok := positiveSerialCopy(block.Bytes); ok {
					block.Bytes = normalized
					pair, err = tls.X509KeyPair(append(pem.EncodeToMemory(block), rest...), key)
				}
				break
			}
			remaining = rest
		}
	}
	if err != nil {
		return err
	}
	if len(pair.Certificate) != countCertificateBlocks(cert) {
		return errors.New("invalid certificate PEM block")
	}
	// tls.X509KeyPair fails when no certificates are present, so index 0 is the leaf.
	for i, der := range pair.Certificate[1:] {
		if _, err := parseCertificateAllowNegativeSerial(der); err != nil {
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
		if _, err := parseCertificateAllowNegativeSerial(block.Bytes); err != nil {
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

// Go rejects negative serials before checking the rest of a certificate.
// Envoy accepts legacy certificates with them. Parse a temporary copy with a
// positive serial so the remaining structure is still checked by crypto/x509.
func parseCertificateAllowNegativeSerial(der []byte) ([]byte, error) {
	_, err := x509.ParseCertificate(der)
	if err == nil {
		return der, nil
	}
	// Only negative-serial failures need the ASN.1 fallback, even if the error was wrapped.
	if !strings.Contains(err.Error(), "negative serial") {
		return nil, err
	}
	normalized, ok := positiveSerialCopy(der)
	if !ok {
		return nil, err
	}
	_, err = x509.ParseCertificate(normalized)
	return normalized, err
}

func positiveSerialCopy(der []byte) ([]byte, bool) {
	var certificate, tbs, serial asn1.RawValue
	if _, err := asn1.Unmarshal(der, &certificate); err != nil {
		return nil, false
	}
	if _, err := asn1.Unmarshal(certificate.Bytes, &tbs); err != nil {
		return nil, false
	}
	serialInput := tbs.Bytes
	rest, err := asn1.Unmarshal(serialInput, &serial)
	if err != nil {
		return nil, false
	}
	if serial.Class == asn1.ClassContextSpecific && serial.Tag == 0 {
		serialInput = rest
		if _, err := asn1.Unmarshal(serialInput, &serial); err != nil {
			return nil, false
		}
	}
	if serial.Class != asn1.ClassUniversal || serial.Tag != asn1.TagInteger ||
		len(serial.Bytes) == 0 || serial.Bytes[0]&0x80 == 0 {
		return nil, false
	}

	offset := len(certificate.FullBytes) - len(certificate.Bytes) +
		len(tbs.FullBytes) - len(tbs.Bytes) +
		len(tbs.Bytes) - len(serialInput) +
		len(serial.FullBytes) - len(serial.Bytes)
	if offset+len(serial.Bytes) > len(der) || !bytes.Equal(der[offset:offset+len(serial.Bytes)], serial.Bytes) {
		return nil, false
	}
	normalized := bytes.Clone(der)
	normalized[offset] = 1
	return normalized, true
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
