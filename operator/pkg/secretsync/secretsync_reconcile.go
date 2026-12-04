// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package secretsync

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"time"

	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	controllerruntime "github.com/cilium/cilium/operator/pkg/controller-runtime"
	"github.com/cilium/cilium/pkg/logging/logfields"
	syncnames "github.com/cilium/cilium/pkg/secretsync/names"
)

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
//
// For more details, check Reconcile and its Result here:
// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.12.2/pkg/reconcile
func (r *secretSyncer) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	scopedLog := r.logger.With(
		logfields.Resource, req.NamespacedName,
	)
	scopedLog.DebugContext(ctx, "Reconciling secret")

	original := &corev1.Secret{}
	if err := r.client.Get(ctx, req.NamespacedName, original); err != nil {
		if k8serrors.IsNotFound(err) {
			scopedLog.DebugContext(ctx, "Unable to get Secret - either deleted or not yet available", logfields.Error, err)

			synced := false
			// Check whether synced secret needs to be deleted from the registered secret namespaces.
			for _, ns := range r.secretNamespaces {
				// Check if there's an existing synced secret for the deleted Secret
				deleted, err := r.cleanupSyncedSecret(ctx, req, scopedLog, ns, syncnames.SyncedSecretName, syncnames.LegacySyncedSecretName)
				if err != nil {
					return controllerruntime.Fail(err)
				}

				synced = synced || deleted
			}

			scopedLog.DebugContext(ctx, "Successfully reconciled Secret", logfields.Action, action(synced))
			return controllerruntime.Success()
		}

		return controllerruntime.Fail(err)
	}

	cleanupNamespaces := map[string]struct{}{}
	for _, ns := range r.secretNamespaces {
		cleanupNamespaces[ns] = struct{}{}
	}

	// Collect validation results before syncing because registrations may share a destination.
	syncNamespaces := map[string]error{}
	for _, reg := range r.registrations {
		if reg.RefObjectCheckFunc(ctx, r.client, r.logger, original) || reg.IsDefaultSecret(original) {
			err := syncNamespaces[reg.SecretsNamespace]
			if err == nil && reg.ValidateSecretData != nil {
				err = reg.ValidateSecretData(original.Data)
			}
			syncNamespaces[reg.SecretsNamespace] = err
		}
	}

	synced := false
	for ns, validationErr := range syncNamespaces {
		delete(cleanupNamespaces, ns)
		if validationErr != nil {
			scopedLog.ErrorContext(ctx, "Skipping sync for Secret with invalid data",
				logfields.K8sNamespace, ns,
				logfields.Error, validationErr,
			)
			r.recorder.Eventf(original, corev1.EventTypeWarning, "InvalidTLSMaterial",
				"Secret validation failed for sync to namespace %s: %v", ns, validationErr)
			continue
		}

		scopedLog.DebugContext(ctx, "Syncing secret", logfields.K8sNamespace, ns)
		if err := r.ensureSyncedSecret(ctx, desiredSyncSecret(ns, original)); err != nil {
			return controllerruntime.Fail(err)
		}

		if _, err := r.cleanupSyncedSecret(ctx, req, scopedLog, ns, syncnames.LegacySyncedSecretName); err != nil {
			return controllerruntime.Fail(err)
		}
		synced = true
	}

	changed := synced

	// Check whether synced secret needs to be deleted from the secret namespaces
	// where the secret is no longer referenced by any registration.
	for ns := range cleanupNamespaces {
		// Check if there's an existing synced secret that should be deleted
		deleted, err := r.cleanupSyncedSecret(ctx, req, scopedLog, ns, syncnames.SyncedSecretName, syncnames.LegacySyncedSecretName)
		if err != nil {
			return controllerruntime.Fail(err)
		}
		changed = changed || deleted
	}

	// Keep resyncing even if there were validation failures.
	if len(syncNamespaces) != 0 {
		resync := r.getJitteredResyncInterval()
		scopedLog.DebugContext(ctx, "Successfully reconciled Secret with resync",
			logfields.Action, action(synced),
			logfields.SyncInterval, resync)
		return ctrl.Result{RequeueAfter: resync}, nil
	}

	// No registration currently references this Secret, so no periodic resync is needed.
	scopedLog.DebugContext(ctx, "Successfully reconciled Secret",
		logfields.Action, action(changed))
	return ctrl.Result{}, nil
}

func (r *secretSyncer) getJitteredResyncInterval() time.Duration {
	// We use the global rand source, as we don't need strong randomness.
	maxJitter := time.Duration(float64(r.resyncInterval) * float64(r.jitterAmount))
	randomJitter := time.Duration(rand.Float64() * float64(maxJitter))
	randomSign := rand.IntN(2)
	if randomSign > 1 {
		return r.resyncInterval + randomJitter
	}

	return r.resyncInterval - randomJitter
}

func action(synced bool) string {
	action := "ignored"
	if synced {
		action = "synced"
	}

	return action
}

func (r *secretSyncer) cleanupSyncedSecret(ctx context.Context, req reconcile.Request, scopedLog *slog.Logger, ns string, nameFuncs ...func(types.NamespacedName) string) (bool, error) {
	source := req.NamespacedName
	deleted := false

	for _, nameFunc := range nameFuncs {
		syncSecret := &corev1.Secret{}
		syncedSecretName := types.NamespacedName{Namespace: ns, Name: nameFunc(source)}
		if err := r.client.Get(ctx, syncedSecretName, syncSecret); err != nil {
			if k8serrors.IsNotFound(err) {
				continue
			}
			return deleted, err
		}

		if !isOwnedBy(syncSecret, source, OwningSecretNamespace, OwningSecretName) {
			scopedLog.DebugContext(ctx, "Skipping synced secret cleanup because ownership labels do not match", logfields.K8sNamespace, ns)
			continue
		}

		// Try to delete existing synced secret
		scopedLog.DebugContext(ctx, "Delete synced secret", logfields.K8sNamespace, ns)
		if err := r.client.Delete(ctx, syncSecret); err != nil {
			return true, err
		}
		deleted = true
	}

	return deleted, nil
}

func desiredSyncSecret(secretsNamespace string, original *corev1.Secret) *corev1.Secret {
	s := &corev1.Secret{}
	s.SetNamespace(secretsNamespace)
	s.SetName(syncnames.SyncedSecretName(types.NamespacedName{Namespace: original.Namespace, Name: original.Name}))
	source := types.NamespacedName{Namespace: original.Namespace, Name: original.Name}
	s.SetAnnotations(original.GetAnnotations())
	setSourceAnnotations(s, SourceKindSecret, source)
	s.SetLabels(original.GetLabels())
	if s.Labels == nil {
		s.Labels = map[string]string{}
	}
	s.Labels[OwningSecretNamespace] = original.Namespace
	s.Labels[OwningSecretName] = original.Name
	s.Immutable = original.Immutable
	s.Data = original.Data
	s.StringData = original.StringData
	s.Type = original.Type

	return s
}

func (r *secretSyncer) ensureSyncedSecret(ctx context.Context, desired *corev1.Secret) error {
	existing := &corev1.Secret{}
	if err := r.client.Get(ctx, client.ObjectKeyFromObject(desired), existing); err != nil {
		if k8serrors.IsNotFound(err) {
			return r.client.Create(ctx, desired)
		}
		return err
	}

	if err := ensureOwnedBy(existing, desired, OwningSecretNamespace, OwningSecretName); err != nil {
		return err
	}

	if existing.Type != desired.Type {
		if err := r.client.Delete(ctx, existing); err != nil && !k8serrors.IsNotFound(err) {
			return err
		}
		return r.client.Create(ctx, desired)
	}

	temp := existing.DeepCopy()
	temp.SetAnnotations(desired.GetAnnotations())
	temp.SetLabels(desired.GetLabels())
	temp.Immutable = desired.Immutable
	temp.Data = desired.Data
	temp.StringData = desired.StringData
	temp.Type = desired.Type

	return r.client.Patch(ctx, temp, client.MergeFrom(existing))
}
