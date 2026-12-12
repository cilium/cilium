// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission

package endpoint

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/cilium/cilium/pkg/completion"
	"github.com/cilium/cilium/pkg/endpoint/regeneration"
	identityPkg "github.com/cilium/cilium/pkg/identity"
	"github.com/cilium/cilium/pkg/logging/logfields"
	"github.com/cilium/cilium/pkg/policy"
	policytypes "github.com/cilium/cilium/pkg/policy/types"
	"github.com/cilium/cilium/pkg/revert"
)

// regenerationFailureReason indicates the reason of regeneration failure.
type regenerationFailureReason int

const (
	// regenerationFailureReasonNone represents a successful regeneration
	regenerationFailureReasonNone regenerationFailureReason = iota
	regenerationFailureReasonEndpointStateInvalid
	regenerationFailureReasonPrepareBuildError
	regenerationFailureReasonDatapathOrchestrationError
	regenerationFailureReasonBPFError
	regenerationFailureReasonProxyPolicyError
	regenerationFailureReasonPolicyBPFError
	regenerationFailureReasonEndpointPolicyUpdateError
	regenerationFailureReasonPolicyRegenerationError
	regenerationFailureReasonUnknown
)

func (r regenerationFailureReason) String() string {
	switch r {
	case regenerationFailureReasonEndpointStateInvalid:
		return "EndpointStateInvalid"
	case regenerationFailureReasonPrepareBuildError:
		return "PrepareBuildError"
	case regenerationFailureReasonDatapathOrchestrationError:
		return "DatapathOrchestrationError"
	case regenerationFailureReasonBPFError:
		return "BPFError"
	case regenerationFailureReasonProxyPolicyError:
		return "ProxyPolicyError"
	case regenerationFailureReasonPolicyBPFError:
		return "PolicyBPFError"
	case regenerationFailureReasonEndpointPolicyUpdateError:
		return "EndpointPolicyUpdateError"
	case regenerationFailureReasonPolicyRegenerationError:
		return "PolicyRegenerationError"
	case regenerationFailureReasonUnknown:
		return "Unknown"
	default:
		return ""
	}
}

// IsPolicyFailure indicates if the the regeneration failed due any policy related reason.
func (r regenerationFailureReason) IsPolicyFailure() bool {
	return r == regenerationFailureReasonPolicyRegenerationError ||
		r == regenerationFailureReasonEndpointPolicyUpdateError ||
		r == regenerationFailureReasonPolicyBPFError ||
		r == regenerationFailureReasonProxyPolicyError
}

// regenerationError is a custom error type for endpoint regeneration related failures.
type regenerationError struct {
	reason regenerationFailureReason
	err    error
}

func newRegenerationError(reason regenerationFailureReason, err error) *regenerationError {
	return &regenerationError{
		reason: reason,
		err:    err,
	}
}

func newRegenerationErrorf(reason regenerationFailureReason, format string, args ...any) *regenerationError {
	return &regenerationError{
		reason: reason,
		err:    fmt.Errorf(format, args...),
	}
}

func (re *regenerationError) GetReason() regenerationFailureReason {
	return re.reason
}

func (re *regenerationError) Error() string {
	return re.err.Error()
}

func (re *regenerationError) Unwrap() error {
	return re.err
}

// RegenerationContext provides context to regenerate() calls to determine
// the caller, and which specific aspects to regeneration are necessary to
// update the datapath to implement the new behavior.
type regenerationContext struct {
	// Reason provides context to source for the regeneration, which is
	// used to generate useful log messages.
	Reason regeneration.Reason

	// Stats are collected during the endpoint regeneration and provided
	// back to the caller
	Stats regenerationStatistics

	// DoneFunc must be called when the most resource intensive portion of
	// the regeneration is done
	DoneFunc func()

	datapathRegenerationContext *datapathRegenerationContext

	parentContext context.Context

	cancelFunc context.CancelFunc
}

func ParseExternalRegenerationMetadata(ctx context.Context, logger *slog.Logger, c context.CancelFunc, e *regeneration.ExternalRegenerationMetadata) *regenerationContext {
	if e.RegenerationLevel == regeneration.Invalid {
		logger.Error("Uninitialized regeneration level", logfields.Reason, e.Reason)
	}

	return &regenerationContext{
		Reason: e.Reason,
		datapathRegenerationContext: &datapathRegenerationContext{
			regenerationLevel: e.RegenerationLevel,
			ctCleaned:         make(chan struct{}),
		},
		parentContext: ctx,
		cancelFunc:    c,
	}
}

// policyMapSyncAction records the full policy map sync attempted by regeneration.
type policyMapSyncAction uint8

const (
	policyMapSyncNotStarted    policyMapSyncAction = iota // The full sync has yet to run.
	policyMapSyncUnchanged                                // The full sync ran without writing to the map.
	policyMapSyncWrite                                    // The full sync may have changed the map, even if it failed.
	policyMapSyncCreateOverlay                            // The full sync tried to create the first shared overlay.
)

// datapathRegenerationContext contains information related to regenerating the
// datapath (BPF, proxy, etc.).
type datapathRegenerationContext struct {
	policyResult       *policyGenerateResult
	bpfHeaderfilesHash string
	epInfoCache        *epInfoCache
	proxyWaitGroup     *completion.WaitGroup
	ctCleaned          chan struct{}
	completionCtx      context.Context
	completionCancel   context.CancelFunc
	currentDir         string
	nextDir            string
	regenerationLevel  regeneration.DatapathRegenerationLevel
	// policyRevision is the revision the regeneration waits for its policy to
	// be current at.
	policyRevision uint64

	policyMapSyncAction policyMapSyncAction
	policyMapDump       policy.MapStateMap

	// proxyPolicyRevision is the desired policy revision recorded while the
	// endpoint is locked, zero for none.
	// After successful Wait this is the revision realized by the Envoy proxy
	// for this endpoint.
	proxyPolicyRevision uint64

	// The selector revision covered by the map state and the submitted proxy policy.
	fullSyncSelectorRevision policytypes.SelectorRevision

	revertibles revert.Revertibles

	// sharedPolicyBatch, if set, collects the endpoint's sync to the shared policy map
	// instead of syncing it right away, see SharedPolicyBatch.
	sharedPolicyBatch *SharedPolicyBatch
	// sharedPolicySync is the endpoint's sync to add to sharedPolicyBatch.
	sharedPolicySync *sharedPolicySync
}

func (ctx *datapathRegenerationContext) prepareForProxyUpdates(parentCtx context.Context) {
	completionCtx, completionCancel := context.WithTimeout(parentCtx, EndpointGenerationTimeout)
	ctx.proxyWaitGroup = completion.NewWaitGroup(completionCtx)
	ctx.completionCtx = completionCtx
	ctx.completionCancel = completionCancel
}

// isPolicyResultCurrent returns whether the policy that ComputeInitialPolicy
// computed for this regeneration can be reused. The identity is compared as
// well as its revision, as a label change bumps the revision before the new
// identity is set.
func (ctx *datapathRegenerationContext) isPolicyResultCurrent(secID identityPkg.NumericIdentity, identityRevision int, policyRevision uint64) bool {
	return ctx.policyResult != nil &&
		ctx.policyResult.identity == secID &&
		ctx.policyResult.identityRevision >= identityRevision &&
		ctx.policyResult.policyRevision >= policyRevision
}
