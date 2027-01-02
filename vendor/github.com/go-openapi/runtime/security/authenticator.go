// SPDX-FileCopyrightText: Copyright 2015-2025 go-swagger maintainers
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"context"
	"net/http"
	"strings"

	"github.com/go-openapi/errors"
	"github.com/go-openapi/swag/typeutils"

	"github.com/go-openapi/runtime"
	"github.com/go-openapi/runtime/internal/challenge"
)

const (
	query            = "query"
	header           = "header"
	cookie           = "cookie"
	accessTokenParam = "access_token"
)

// HTTPAuthenticator is a function that authenticates a HTTP request.
func HTTPAuthenticator(handler func(*http.Request) (bool, any, error)) runtime.Authenticator {
	return runtime.AuthenticatorFunc(func(params any) (bool, any, error) {
		if request, ok := params.(*http.Request); ok {
			return handler(request)
		}
		if scoped, ok := params.(*ScopedAuthRequest); ok {
			return handler(scoped.Request)
		}
		return false, nil, nil
	})
}

// HttpAuthenticator aliases [HTTPAuthenticator] for backward-compatibility.
//
// Deprecated: use [HTTPAuthenticator] instead.
func HttpAuthenticator(handler func(*http.Request) (bool, any, error)) runtime.Authenticator { //nolint:revive
	return HTTPAuthenticator(handler)
}

// ScopedAuthenticator is a function that authenticates an [http.Request] against a list of valid scopes.
func ScopedAuthenticator(handler func(*ScopedAuthRequest) (bool, any, error)) runtime.Authenticator {
	return runtime.AuthenticatorFunc(func(params any) (bool, any, error) {
		if request, ok := params.(*ScopedAuthRequest); ok {
			return handler(request)
		}
		return false, nil, nil
	})
}

// UserPassAuthentication validates a basic-auth credential.
//
// Implementations comparing the password (or any derived secret) against a
// known value MUST use [crypto/subtle.ConstantTimeCompare]: the runtime
// extracts the credential from the request and delegates the comparison
// here, and does not enforce a constant-time posture on the caller's behalf.
type UserPassAuthentication func(string, string) (any, error)

// UserPassAuthenticationCtx is the [context.Context]-aware variant of
// [UserPassAuthentication]. The same constant-time-comparison guidance
// applies.
//
// The returned context replaces the context of the request. Return nil to keep
// the current one, for instance with an error.
type UserPassAuthenticationCtx func(context.Context, string, string) (context.Context, any, error)

// TokenAuthentication validates an API-key token.
//
// Implementations comparing the token against a known value MUST use
// [crypto/subtle.ConstantTimeCompare]; the runtime delegates the comparison
// here and does not enforce a constant-time posture on the caller's behalf.
type TokenAuthentication func(string) (any, error)

// TokenAuthenticationCtx is the [context.Context]-aware variant of
// [TokenAuthentication]. The same constant-time-comparison guidance
// applies.
//
// The returned context replaces the context of the request. Return nil to keep
// the current one, for instance with an error.
type TokenAuthenticationCtx func(context.Context, string) (context.Context, any, error)

// ScopedTokenAuthentication validates a bearer/OAuth2 token along with the
// scopes required for the operation.
//
// Implementations comparing the token against a known value MUST use
// [crypto/subtle.ConstantTimeCompare]; the runtime delegates the comparison
// here and does not enforce a constant-time posture on the caller's behalf.
type ScopedTokenAuthentication func(string, []string) (any, error)

// ScopedTokenAuthenticationCtx is the [context.Context]-aware variant of
// [ScopedTokenAuthentication]. The same constant-time-comparison guidance
// applies.
//
// The returned context replaces the context of the request. Return nil to keep
// the current one, for instance with an error.
type ScopedTokenAuthenticationCtx func(context.Context, string, []string) (context.Context, any, error)

var DefaultRealmName = "API"

type secCtxKey uint8

const (
	oauth2SchemeName secCtxKey = iota
)

// FailedBasicAuth returns the realm of the basic authentication that rejected the request.
//
// It returns an empty string when basic authentication did not run, or when the request was accepted, by basic
// authentication or by another scheme.
func FailedBasicAuth(r *http.Request) string {
	return FailedBasicAuthCtx(r.Context())
}

// FailedBasicAuthCtx is like [FailedBasicAuth], for the context of a request.
func FailedBasicAuthCtx(ctx context.Context) string {
	for _, c := range challenge.From(ctx) {
		if c.Scheme == challenge.Basic {
			return c.Realm
		}
	}

	return ""
}

func OAuth2SchemeName(r *http.Request) string {
	return OAuth2SchemeNameCtx(r.Context())
}

func OAuth2SchemeNameCtx(ctx context.Context) string {
	v, ok := ctx.Value(oauth2SchemeName).(string)
	if !ok {
		return ""
	}
	return v
}

// BasicAuth creates a basic auth authenticator with the provided authentication function.
func BasicAuth(authenticate UserPassAuthentication) runtime.Authenticator {
	return BasicAuthRealm(DefaultRealmName, authenticate)
}

// BasicAuthRealm creates a basic auth authenticator with the provided authentication function and realm name.
func BasicAuthRealm(realm string, authenticate UserPassAuthentication) runtime.Authenticator {
	if realm == "" {
		realm = DefaultRealmName
	}

	return HttpAuthenticator(func(r *http.Request) (bool, any, error) {
		if usr, pass, ok := r.BasicAuth(); ok {
			p, err := authenticate(usr, pass)
			if rejected(p, err) {
				addChallenge(r.Context(), r, basicChallenge(realm))
			}
			return true, p, err
		}
		addChallenge(r.Context(), r, basicChallenge(realm))
		return false, nil, nil
	})
}

// BasicAuthCtx creates a basic auth authenticator with the provided authentication function with support for [context.Context].
func BasicAuthCtx(authenticate UserPassAuthenticationCtx) runtime.Authenticator {
	return BasicAuthRealmCtx(DefaultRealmName, authenticate)
}

// BasicAuthRealmCtx creates a basic auth authenticator with the provided authentication function and realm name with support for [context.Context].
func BasicAuthRealmCtx(realm string, authenticate UserPassAuthenticationCtx) runtime.Authenticator {
	if realm == "" {
		realm = DefaultRealmName
	}

	return HttpAuthenticator(func(r *http.Request) (bool, any, error) {
		if usr, pass, ok := r.BasicAuth(); ok {
			ctx, p, err := authenticate(r.Context(), usr, pass)
			ctx = contextOr(ctx, r.Context())
			if rejected(p, err) {
				addChallenge(ctx, r, basicChallenge(realm))
			} else {
				setContext(ctx, r)
			}
			return true, p, err
		}
		addChallenge(r.Context(), r, basicChallenge(realm))
		return false, nil, nil
	})
}

// APIKeyAuth creates an authenticator that uses a token for authorization.
//
// The token is read from the header, query parameter or cookie called name,
// as in sets it: "header", "query" or "cookie", in any case. Any other value
// panics.
//
// A request without the token returns (false, nil, nil), so other schemes can
// apply.
func APIKeyAuth(name, in string, authenticate TokenAuthentication) runtime.Authenticator {
	getToken := apiKeyGetter(name, in)

	return HttpAuthenticator(func(r *http.Request) (bool, any, error) {
		token := getToken(r)
		if token == "" {
			return false, nil, nil
		}

		p, err := authenticate(token)
		return true, p, err
	})
}

// APIKeyAuthCtx creates an authenticator that uses a token for authorization with support for [context.Context].
//
// It reads the token like [APIKeyAuth].
func APIKeyAuthCtx(name, in string, authenticate TokenAuthenticationCtx) runtime.Authenticator {
	getToken := apiKeyGetter(name, in)

	return HttpAuthenticator(func(r *http.Request) (bool, any, error) {
		token := getToken(r)
		if token == "" {
			return false, nil, nil
		}

		ctx, p, err := authenticate(r.Context(), token)
		setContext(contextOr(ctx, r.Context()), r)
		return true, p, err
	})
}

// apiKeyGetter returns a function reading the API key called name from a request.
//
// It panics when in is not "header", "query" or "cookie": a bad value is most
// likely a typo in the code that builds the authenticator.
func apiKeyGetter(name, in string) func(*http.Request) string {
	switch strings.ToLower(in) {
	case header:
		return func(r *http.Request) string { return r.Header.Get(name) }
	case query:
		return func(r *http.Request) string { return r.URL.Query().Get(name) }
	case cookie:
		return func(r *http.Request) string {
			c, err := r.Cookie(name)
			if err != nil {
				return ""
			}

			return c.Value
		}
	default:
		panic(errors.New(http.StatusInternalServerError,
			"api key auth: in value needs to be either \"query\", \"header\" or \"cookie\""))
	}
}

// ScopedAuthRequest contains both the [http.Request] and the required scopes for a particular operation.
type ScopedAuthRequest struct {
	Request        *http.Request
	RequiredScopes []string
}

// BearerAuth for use with oauth2 flows.
//
// A request that it rejects with status 401 or 403 gets a Bearer challenge in the WWW-Authenticate header, as in RFC
// 6750: without an error when there is no token, with "invalid_token" for a 401, and with "insufficient_scope" and the
// required scopes for a 403. The realm is [DefaultRealmName].
func BearerAuth(name string, authenticate ScopedTokenAuthentication) runtime.Authenticator {
	const prefix = "Bearer "
	realm := DefaultRealmName

	return ScopedAuthenticator(func(r *ScopedAuthRequest) (bool, any, error) {
		var token string
		hdr := r.Request.Header.Get(runtime.HeaderAuthorization)
		if after, ok := strings.CutPrefix(hdr, prefix); ok {
			token = after
		}
		if token == "" {
			qs := r.Request.URL.Query()
			token = qs.Get(accessTokenParam)
		}
		//#nosec
		ct, _, _ := runtime.ContentType(r.Request.Header)
		if token == "" && (ct == "application/x-www-form-urlencoded" || ct == "multipart/form-data") {
			token = r.Request.FormValue(accessTokenParam)
		}

		if token == "" {
			addChallenge(r.Request.Context(), r.Request, challenge.Challenge{Scheme: challenge.Bearer, Realm: realm})
			return false, nil, nil
		}

		rctx := context.WithValue(r.Request.Context(), oauth2SchemeName, name)
		*r.Request = *r.Request.WithContext(rctx)
		p, err := authenticate(token, r.RequiredScopes)
		if rejected(p, err) {
			addChallenge(rctx, r.Request, bearerChallenge(realm, r.RequiredScopes, err))
		}
		return true, p, err
	})
}

// BearerAuthCtx for use with oauth2 flows with support for [context.Context].
//
// It sends the same challenges as [BearerAuth].
func BearerAuthCtx(name string, authenticate ScopedTokenAuthenticationCtx) runtime.Authenticator {
	const prefix = "Bearer "
	realm := DefaultRealmName

	return ScopedAuthenticator(func(r *ScopedAuthRequest) (bool, any, error) {
		var token string
		hdr := r.Request.Header.Get(runtime.HeaderAuthorization)
		if after, ok := strings.CutPrefix(hdr, prefix); ok {
			token = after
		}
		if token == "" {
			qs := r.Request.URL.Query()
			token = qs.Get(accessTokenParam)
		}
		//#nosec
		ct, _, _ := runtime.ContentType(r.Request.Header)
		if token == "" && (ct == "application/x-www-form-urlencoded" || ct == "multipart/form-data") {
			token = r.Request.FormValue(accessTokenParam)
		}

		if token == "" {
			addChallenge(r.Request.Context(), r.Request, challenge.Challenge{Scheme: challenge.Bearer, Realm: realm})
			return false, nil, nil
		}

		rctx := context.WithValue(r.Request.Context(), oauth2SchemeName, name)
		ctx, p, err := authenticate(rctx, token, r.RequiredScopes)
		ctx = contextOr(ctx, rctx)
		if rejected(p, err) {
			addChallenge(ctx, r.Request, bearerChallenge(realm, r.RequiredScopes, err))
		} else {
			setContext(ctx, r.Request)
		}
		return true, p, err
	})
}

// contextOr returns ctx, or fallback when ctx is nil.
//
// A credential check may return a nil context, most often with an error: passing
// it to [http.Request.WithContext] would panic.
func contextOr(ctx, fallback context.Context) context.Context {
	if ctx == nil {
		return fallback
	}

	return ctx
}

// rejected returns true when an authentication function did not accept a credential: it returned an error or no principal.
func rejected(principal any, err error) bool {
	return err != nil || typeutils.IsZero(principal)
}

func basicChallenge(realm string) challenge.Challenge {
	return challenge.Challenge{Scheme: challenge.Basic, Realm: realm}
}

// bearerChallenge returns the challenge for a token rejected with err.
func bearerChallenge(realm string, scopes []string, err error) challenge.Challenge {
	c := challenge.Challenge{Scheme: challenge.Bearer, Realm: realm}

	if err == nil { // no principal: the response is a 401
		c.Error = challenge.InvalidToken

		return c
	}

	switch challenge.Status(err) {
	case http.StatusUnauthorized:
		c.Error = challenge.InvalidToken
	case http.StatusForbidden:
		c.Error = challenge.InsufficientScope
		c.Scopes = scopes
	}

	return c
}

// addChallenge replaces the context of r by ctx, with the challenges that r already has and c.
func addChallenge(ctx context.Context, r *http.Request, c challenge.Challenge) {
	challenges := challenge.Append(challenge.From(r.Context()), c) //nolint:contextcheck // reads the request context on purpose
	*r = *r.WithContext(challenge.With(ctx, challenges))
}

// setContext replaces the context of r by ctx, with the challenges that r already has.
//
// An authentication function may return a context that does not derive from the context of r, so without its challenges.
func setContext(ctx context.Context, r *http.Request) {
	if challenges := challenge.From(r.Context()); len(challenges) > 0 { //nolint:contextcheck // reads the request context on purpose
		ctx = challenge.With(ctx, challenges)
	}
	*r = *r.WithContext(ctx)
}
