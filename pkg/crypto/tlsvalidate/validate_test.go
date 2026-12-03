// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package tlsvalidate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSecretData(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	otherKeyDER, err := x509.MarshalECPrivateKey(otherKey)
	require.NoError(t, err)

	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	privateKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	unmatchedKey := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: otherKeyDER})
	badCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("invalid certificate")})
	badKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("invalid private key")})
	badPEM := []byte("-----BEGIN CERTIFICATE-----\ninvalid base64!\n-----END CERTIFICATE-----\n")
	negativeDER := bytes.Clone(certDER)
	serialOffset := bytes.Index(negativeDER[:32], []byte{2, 1, 1})
	require.NotEqual(t, -1, serialOffset)
	negativeDER[serialOffset+2] = 0xff
	negativeCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: negativeDER})
	malformedNegativeDER := bytes.Clone(negativeDER)
	require.Equal(t, byte(0x30), malformedNegativeDER[serialOffset+3])
	malformedNegativeDER[serialOffset+3] = 0x31
	malformedNegativeCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: malformedNegativeDER})

	tests := []struct {
		name      string
		data      map[string][]byte
		wantError string
	}{
		{
			name: "certificate chain and matching key",
			data: map[string][]byte{"tls.crt": bytes.Join([][]byte{cert, cert}, nil), "tls.key": privateKey},
		},
		{
			name: "key pair with optional empty CA",
			data: map[string][]byte{"tls.crt": cert, "tls.key": privateKey, "ca.crt": nil},
		},
		{
			name: "CA bundle with preamble and multiple certificates",
			data: map[string][]byte{"ca.crt": bytes.Join([][]byte{[]byte("CA bundle\n"), cert, cert}, nil)},
		},
		{
			name: "CA bundle with legacy negative serial certificate",
			data: map[string][]byte{"ca.crt": bytes.Join([][]byte{cert, negativeCert}, nil)},
		},
		{
			name: "key pair with legacy negative serial leaf",
			data: map[string][]byte{"tls.crt": negativeCert, "tls.key": privateKey},
		},
		{
			name: "key pair with legacy negative serial chain certificate",
			data: map[string][]byte{"tls.crt": bytes.Join([][]byte{cert, negativeCert}, nil), "tls.key": privateKey},
		},
		{
			name:      "negative serial leaf with unmatched key",
			data:      map[string][]byte{"tls.crt": negativeCert, "tls.key": unmatchedKey},
			wantError: "private key does not match public key",
		},
		{
			name:      "malformed negative serial leaf",
			data:      map[string][]byte{"tls.crt": malformedNegativeCert, "tls.key": privateKey},
			wantError: "malformed signature algorithm identifier",
		},
		{
			name: "generic and session ticket data",
			data: map[string][]byte{"generic": []byte("value"), "tls.sessionticket.key": []byte("ticket")},
		},
		{
			name: "generic data with empty TLS fields",
			data: map[string][]byte{"generic": []byte("value"), "tls.crt": nil, "tls.key": nil, "ca.crt": nil},
		},
		{
			name: "CA bundle with empty TLS key pair fields",
			data: map[string][]byte{"ca.crt": cert, "tls.crt": nil, "tls.key": nil},
		},
		{
			name:      "generic data with selected malformed TLS key pair",
			data:      map[string][]byte{"generic": []byte("value"), "tls.crt": badCert, "tls.key": privateKey},
			wantError: "tls.crt and tls.key",
		},
		{
			name:      "invalid leaf certificate",
			data:      map[string][]byte{"tls.crt": badCert, "tls.key": privateKey},
			wantError: "tls.crt and tls.key",
		},
		{
			name:      "invalid second certificate in chain",
			data:      map[string][]byte{"tls.crt": bytes.Join([][]byte{cert, badCert}, nil), "tls.key": privateKey},
			wantError: "certificate 2",
		},
		{
			name:      "malformed PEM in certificate chain",
			data:      map[string][]byte{"tls.crt": bytes.Join([][]byte{cert, badPEM, cert}, nil), "tls.key": privateKey},
			wantError: "invalid certificate PEM block",
		},
		{
			name:      "missing private key",
			data:      map[string][]byte{"tls.crt": cert},
			wantError: "tls.crt and tls.key",
		},
		{
			name:      "empty certificate and key",
			data:      map[string][]byte{"tls.crt": nil, "tls.key": nil},
			wantError: "tls.crt and tls.key",
		},
		{
			name:      "malformed private key",
			data:      map[string][]byte{"tls.crt": cert, "tls.key": badKey},
			wantError: "private key",
		},
		{
			name:      "private key does not match",
			data:      map[string][]byte{"tls.crt": cert, "tls.key": unmatchedKey},
			wantError: "private key does not match public key",
		},
		{
			name:      "malformed PEM in CA bundle",
			data:      map[string][]byte{"ca.crt": bytes.Join([][]byte{cert, badPEM, cert}, nil)},
			wantError: "invalid certificate PEM block",
		},
		{
			name:      "invalid second certificate in CA bundle",
			data:      map[string][]byte{"ca.crt": bytes.Join([][]byte{cert, badCert}, nil)},
			wantError: "ca.crt: certificate 2",
		},
		{
			name:      "malformed certificate with negative serial",
			data:      map[string][]byte{"ca.crt": malformedNegativeCert},
			wantError: "malformed signature algorithm identifier",
		},
		{
			name:      "invalid optional CA in key pair Secret",
			data:      map[string][]byte{"tls.crt": cert, "tls.key": privateKey, "ca.crt": badCert},
			wantError: "ca.crt: certificate 1",
		},
		{
			name:      "empty CA bundle",
			data:      map[string][]byte{"ca.crt": nil},
			wantError: "no certificate PEM blocks found",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := SecretData(tt.data)
			if tt.wantError != "" {
				require.ErrorContains(t, err, tt.wantError)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
