// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package policy

import (
	"log/slog"
	"sync"

	"github.com/cilium/statedb"

	"github.com/cilium/cilium/pkg/logging/logfields"
)

// TriggerPolicyUpdates force full policy recomputation before
// regenerating all endpoints.
// This artificially bumps the policy revision, invalidating
// all cached policies. This is done when an additional resource
// used in policy calculation has changed.
func (u *Updater) TriggerPolicyUpdates(reason string) {
	u.RecomputeAll()
	u.logger.Info("Triggering full policy recalculation and regeneration of all endpoints", logfields.Reason, reason)
	u.regen.RegenerateAllForPolicy()
}

// RecomputeAll bumps the policy revision and recomputes the policy of all
// identities at it. The caller must then regenerate all endpoints. Outside of
// the policy importer, this is the only way to bump the revision, see
// BumpRevision.
func (u *Updater) RecomputeAll() {
	u.computer.RecomputeIdentityPolicyForAllIdentities(u.repo.BumpRevision())
}

// NewUpdater returns a new Updater instance to handle triggering policy
// updates ready for use.
func NewUpdater(logger *slog.Logger, r PolicyRepository, c computer, regen regenerator) *Updater {
	return &Updater{
		logger:   logger,
		regen:    regen,
		repo:     r,
		computer: c,
	}
}

// Updater is responsible for triggering policy updates, in order to perform
// policy recalculation.
type Updater struct {
	logger   *slog.Logger
	repo     PolicyRepository
	computer computer
	regen    regenerator
}

type regenerator interface {
	// RegenerateAllForPolicy triggers regeneration of all endpoints after
	// policy has been recomputed. See endpointmanager.EndpointManager.
	RegenerateAllForPolicy() *sync.WaitGroup
}

type computer interface {
	RecomputeIdentityPolicyForAllIdentities(toRev uint64) (*statedb.WatchSet, error)
}
