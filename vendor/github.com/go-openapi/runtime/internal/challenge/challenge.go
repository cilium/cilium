// SPDX-FileCopyrightText: Copyright 2015-2025 go-swagger maintainers
// SPDX-License-Identifier: Apache-2.0

// Package challenge keeps the WWW-Authenticate challenges of a request in its context.
//
// The authenticators of package security add a challenge when they do not accept a request. Package middleware writes
// the challenges with the error response, or clears them when another authenticator accepts the request.
package challenge

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	apierrors "github.com/go-openapi/errors"
	"github.com/go-openapi/swag/typeutils"
)

// Authentication schemes with a challenge.
//
// There is none for API keys: no HTTP authentication scheme is registered for them.
const (
	Basic  = "Basic"
	Bearer = "Bearer"
)

// Error codes of a Bearer challenge, from RFC 6750 section 3.1.
const (
	InvalidToken      = "invalid_token"
	InsufficientScope = "insufficient_scope"
)

// Challenge is one value of the WWW-Authenticate header.
type Challenge struct {
	Scheme string
	Realm  string
	Error  string
	Scopes []string
}

// String formats the challenge as a header value.
func (c Challenge) String() string {
	var b strings.Builder

	fmt.Fprintf(&b, "%s realm=%q", c.Scheme, c.Realm)
	if c.Error != "" {
		fmt.Fprintf(&b, ", error=%q", c.Error)
	}
	if len(c.Scopes) > 0 {
		fmt.Fprintf(&b, ", scope=%q", strings.Join(c.Scopes, " "))
	}

	return b.String()
}

type ctxKey struct{}

// With returns a copy of ctx that holds the given challenges, and no other.
func With(ctx context.Context, challenges []Challenge) context.Context {
	return context.WithValue(ctx, ctxKey{}, challenges)
}

// From returns the challenges held by ctx.
func From(ctx context.Context) []Challenge {
	challenges, _ := ctx.Value(ctxKey{}).([]Challenge)

	return challenges
}

// Append returns a copy of challenges with c added.
//
// c replaces a challenge for the same scheme: a security requirement may try a scheme several times, with different
// scopes.
func Append(challenges []Challenge, c Challenge) []Challenge {
	result := make([]Challenge, 0, len(challenges)+1)
	for _, other := range challenges {
		if other.Scheme != c.Scheme {
			result = append(result, other)
		}
	}

	return append(result, c)
}

// Status returns the HTTP status code carried by err, or 0 when err has none.
func Status(err error) int {
	var apiError apierrors.Error
	if !errors.As(err, &apiError) || typeutils.IsNil(apiError) {
		return 0
	}

	return int(apiError.Code())
}

// AppliesTo returns true when the response to err should hold the challenges.
//
// This is the case for status codes 401 and 403. An error without a status code is also accepted, because the ServeError
// function of the API may map it to one of these.
func AppliesTo(err error) bool {
	switch Status(err) {
	case 0, http.StatusUnauthorized, http.StatusForbidden:
		return true
	default:
		return false
	}
}
