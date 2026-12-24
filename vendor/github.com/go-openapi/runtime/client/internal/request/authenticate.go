// SPDX-FileCopyrightText: Copyright 2015-2025 go-swagger maintainers
// SPDX-License-Identifier: Apache-2.0

package request

import (
	"context"

	"github.com/go-openapi/runtime"
	"github.com/go-openapi/strfmt"
)

// Authenticate calls auth.AuthenticateRequestContext with ctx when auth implements
// [runtime.ClientAuthInfoWriterContext], and auth.AuthenticateRequest otherwise.
func Authenticate(ctx context.Context, auth runtime.ClientAuthInfoWriter, req runtime.ClientRequest, registry strfmt.Registry) error {
	if withContext, ok := auth.(runtime.ClientAuthInfoWriterContext); ok {
		return withContext.AuthenticateRequestContext(ctx, req, registry)
	}

	return auth.AuthenticateRequest(req, registry)
}
