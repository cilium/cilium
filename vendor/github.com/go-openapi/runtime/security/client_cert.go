// SPDX-FileCopyrightText: Copyright 2015-2025 go-swagger maintainers
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	stderrors "errors"
	"net/http"
	"strings"

	"github.com/go-openapi/errors"

	"github.com/go-openapi/runtime"
)

// Headers defined by RFC 9440, set by a proxy that terminates TLS.
const (
	headerClientCert      = "Client-Cert"
	headerClientCertChain = "Client-Cert-Chain"
)

var (
	errClientCertNotVerified = stderrors.New("client certificate: not verified")
	errClientCertHeader      = stderrors.New("client certificate: invalid header")
)

// ClientCertAuthentication authenticates a request with a client certificate.
//
// The certificate is verified. The function maps it to a principal, and may reject it.
type ClientCertAuthentication func(*x509.Certificate) (any, error)

// ClientCertAuthenticationCtx authenticates a request with a client certificate, with support for [context.Context].
//
// The certificate is verified. The function maps it to a principal, and may reject it.
type ClientCertAuthenticationCtx func(context.Context, *x509.Certificate) (context.Context, any, error)

// ClientCertOption configures [ClientCertAuth] and [ClientCertAuthCtx].
type ClientCertOption func(*clientCertOptions)

type clientCertOptions struct {
	roots   *x509.CertPool
	trusted func(*http.Request) bool
}

// WithClientCAs verifies the client certificate against the authorities in pool, for the client authentication usage.
//
// Use it when the TLS configuration of the server does not verify certificates ([crypto/tls.RequestClientCert]), or to
// accept different authorities in different security schemes.
//
// It panics when pool is nil.
func WithClientCAs(pool *x509.CertPool) ClientCertOption {
	if pool == nil { // x509 would use the authorities of the system
		panic("security.WithClientCAs: nil pool")
	}

	return func(o *clientCertOptions) {
		o.roots = pool
	}
}

// WithClientCertHeader reads the client certificate from the Client-Cert header (RFC 9440) when the request comes from a
// proxy that terminates TLS.
//
// Any client can send this header. trusted must return true only for a request sent by your proxy, and the proxy must
// remove the header from the requests it receives. When trusted returns true, the certificate of the connection is
// ignored: it is the certificate of the proxy. When it returns false, the header is ignored.
//
// The proxy verifies the certificate. Add [WithClientCAs] to verify it again: the certificates of the Client-Cert-Chain
// header then serve as intermediates.
//
// It panics when trusted is nil.
func WithClientCertHeader(trusted func(*http.Request) bool) ClientCertOption {
	if trusted == nil {
		panic("security.WithClientCertHeader: nil function")
	}

	return func(o *clientCertOptions) {
		o.trusted = trusted
	}
}

// ClientCertAuth creates an authenticator that uses the TLS certificate of the client as a credential.
//
// The server must ask for a certificate: see ClientAuth in [crypto/tls.Config]. The authenticator does not apply to a
// request without a certificate. It rejects a certificate that nothing has verified with status 401: either the TLS
// configuration verifies it, or use [WithClientCAs].
//
// The Client-Cert header is ignored, unless you use [WithClientCertHeader].
func ClientCertAuth(authenticate ClientCertAuthentication, opts ...ClientCertOption) runtime.Authenticator {
	options := newClientCertOptions(opts)

	return HTTPAuthenticator(func(r *http.Request) (bool, any, error) {
		cert, err := options.certificate(r)
		if err != nil {
			return true, nil, errors.Unauthenticated("client certificate")
		}
		if cert == nil {
			return false, nil, nil
		}

		p, err := authenticate(cert)
		return true, p, err
	})
}

// ClientCertAuthCtx creates an authenticator that uses the TLS certificate of the client as a credential, with support for
// [context.Context].
//
// It gets and verifies the certificate like [ClientCertAuth].
func ClientCertAuthCtx(authenticate ClientCertAuthenticationCtx, opts ...ClientCertOption) runtime.Authenticator {
	options := newClientCertOptions(opts)

	return HTTPAuthenticator(func(r *http.Request) (bool, any, error) {
		cert, err := options.certificate(r)
		if err != nil {
			return true, nil, errors.Unauthenticated("client certificate")
		}
		if cert == nil {
			return false, nil, nil
		}

		ctx, p, err := authenticate(r.Context(), cert)
		setContext(contextOr(ctx, r.Context()), r)
		return true, p, err
	})
}

func newClientCertOptions(opts []ClientCertOption) clientCertOptions {
	var o clientCertOptions
	for _, apply := range opts {
		apply(&o)
	}

	return o
}

// certificate returns the verified certificate of the client, or nil when there is none.
func (o *clientCertOptions) certificate(r *http.Request) (*x509.Certificate, error) {
	if o.trusted != nil && o.trusted(r) {
		return o.fromHeader(r.Header)
	}

	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, nil //nolint:nilnil // the request has no certificate, which is not an error
	}

	cert := r.TLS.PeerCertificates[0]
	if o.roots != nil {
		return cert, o.verify(cert, r.TLS.PeerCertificates[1:])
	}
	if len(r.TLS.VerifiedChains) == 0 {
		return nil, errClientCertNotVerified
	}

	return cert, nil
}

func (o *clientCertOptions) fromHeader(header http.Header) (*x509.Certificate, error) {
	values := header.Values(headerClientCert)
	if len(values) == 0 {
		return nil, nil //nolint:nilnil // the request has no certificate, which is not an error
	}
	if len(values) > 1 {
		return nil, errClientCertHeader
	}

	cert, err := parseCertHeader(values[0])
	if err != nil || o.roots == nil {
		return cert, err
	}

	var chain []*x509.Certificate
	if values := header.Values(headerClientCertChain); len(values) > 0 {
		for item := range strings.SplitSeq(strings.Join(values, ","), ",") {
			intermediate, err := parseCertHeader(item)
			if err != nil {
				return nil, err
			}
			chain = append(chain, intermediate)
		}
	}

	return cert, o.verify(cert, chain)
}

func (o *clientCertOptions) verify(cert *x509.Certificate, chain []*x509.Certificate) error {
	intermediates := x509.NewCertPool()
	for _, c := range chain {
		intermediates.AddCert(c)
	}

	_, err := cert.Verify(x509.VerifyOptions{
		Roots:         o.roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})

	return err
}

// parseCertHeader parses a DER certificate encoded as a Byte Sequence (RFC 8941): base64 between colons.
func parseCertHeader(value string) (*x509.Certificate, error) {
	const minLength = 2 // the colons

	value = strings.Trim(value, " \t")
	if len(value) < minLength || value[0] != ':' || value[len(value)-1] != ':' {
		return nil, errClientCertHeader
	}

	der, err := base64.StdEncoding.DecodeString(value[1 : len(value)-1])
	if err != nil {
		return nil, errClientCertHeader
	}

	return x509.ParseCertificate(der)
}

// CertSubject returns the subject of a certificate as a string, such as "CN=billing,O=Acme" (RFC 2253).
//
// A subject is unique within one authority only. It is empty when the certificate names its holder in another place, such
// as [x509.Certificate.DNSNames].
func CertSubject(cert *x509.Certificate) string {
	// cert.Subject drops a repeated attribute, such as a second CN
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(cert.RawSubject, &rdns); err != nil || len(rest) > 0 {
		return cert.Subject.String()
	}

	return rdns.String()
}
