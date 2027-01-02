// SPDX-FileCopyrightText: Copyright 2015-2025 go-swagger maintainers
// SPDX-License-Identifier: Apache-2.0

package client

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-openapi/strfmt"

	"github.com/go-openapi/runtime"
	"github.com/go-openapi/runtime/client/internal/request"
)

const headerCookie = "Cookie"

// PassThroughAuth never manipulates the request.
var PassThroughAuth runtime.ClientAuthInfoWriter

func init() {
	PassThroughAuth = runtime.ClientAuthInfoWriterFunc(func(_ runtime.ClientRequest, _ strfmt.Registry) error { return nil })
}

// BasicAuth provides a basic auth info writer.
func BasicAuth(username, password string) runtime.ClientAuthInfoWriter {
	return runtime.ClientAuthInfoWriterFunc(func(r runtime.ClientRequest, _ strfmt.Registry) error {
		encoded := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		return r.SetHeaderParam(runtime.HeaderAuthorization, "Basic "+encoded)
	})
}

// APIKeyAuth provides an API key auth info writer.
//
// in is one of "query", "header" or "cookie", in any case. For "cookie", the writer adds
// name=value to the Cookie header of the request and keeps the cookies already there.
//
// For any other value of in, or for a cookie name or value that [http.Cookie.Valid] rejects,
// the writer returns an error when the request is built.
func APIKeyAuth(name, in, value string) runtime.ClientAuthInfoWriter {
	switch strings.ToLower(in) {
	case "query":
		return runtime.ClientAuthInfoWriterFunc(func(r runtime.ClientRequest, _ strfmt.Registry) error {
			return r.SetQueryParam(name, value)
		})
	case "header":
		return runtime.ClientAuthInfoWriterFunc(func(r runtime.ClientRequest, _ strfmt.Registry) error {
			return r.SetHeaderParam(name, value)
		})
	case "cookie":
		return apiKeyCookie(name, value)
	default:
		err := fmt.Errorf("api key auth: in must be %q, %q or %q, got %q", "query", "header", "cookie", in)

		return runtime.ClientAuthInfoWriterFunc(func(_ runtime.ClientRequest, _ strfmt.Registry) error {
			return err
		})
	}
}

func apiKeyCookie(name, value string) runtime.ClientAuthInfoWriter {
	// Secure, HttpOnly and SameSite are Set-Cookie attributes: a request Cookie header carries only name=value.
	cookie := &http.Cookie{Name: name, Value: value} //nolint:gosec // G124 applies to Set-Cookie, see above
	if err := cookie.Valid(); err != nil {
		err = fmt.Errorf("api key auth: %w", err)

		return runtime.ClientAuthInfoWriterFunc(func(_ runtime.ClientRequest, _ strfmt.Registry) error {
			return err
		})
	}

	pair := cookie.String()

	return runtime.ClientAuthInfoWriterFunc(func(r runtime.ClientRequest, _ strfmt.Registry) error {
		cookies := pair
		if existing := r.GetHeaderParams().Get(headerCookie); existing != "" {
			cookies = existing + "; " + pair
		}

		return r.SetHeaderParam(headerCookie, cookies)
	})
}

// BearerToken provides a header based oauth2 bearer access token auth info writer.
func BearerToken(token string) runtime.ClientAuthInfoWriter {
	return runtime.ClientAuthInfoWriterFunc(func(r runtime.ClientRequest, _ strfmt.Registry) error {
		return r.SetHeaderParam(runtime.HeaderAuthorization, "Bearer "+token)
	})
}

// Compose combines multiple ClientAuthInfoWriters into a single one.
// Useful when multiple auth headers are needed.
//
// Compose passes the request context to the writers that implement
// [runtime.ClientAuthInfoWriterContext], and skips nil writers.
func Compose(auths ...runtime.ClientAuthInfoWriter) runtime.ClientAuthInfoWriter {
	return runtime.ClientAuthInfoWriterContextFunc(func(ctx context.Context, r runtime.ClientRequest, reg strfmt.Registry) error {
		for _, auth := range auths {
			if auth == nil {
				continue
			}
			if err := request.Authenticate(ctx, auth, r, reg); err != nil {
				return err
			}
		}
		return nil
	})
}
