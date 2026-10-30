// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package infraendpoints

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/containernetworking/cni/libcni"
	"github.com/google/renameio/v2"

	"github.com/cilium/cilium/pkg/logging/logfields"
)

const delegatedIPAMStateSubdir = "delegated-ipam"

type delegatedIPAMLease struct {
	IPs        []netip.Addr `json:"ips"`
	ConfigHash string       `json:"config_hash"`
}

// delegatedIPAMConfigHash hashes the config handed to the IPAM plugin.
func delegatedIPAMConfigHash(conf *libcni.PluginConfig) string {
	sum := sha256.Sum256(conf.Bytes)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (r *infraIPAllocator) delegatedIPAMLeasePath(owner string) string {
	return filepath.Join(r.daemonConfig.StateDir, delegatedIPAMStateSubdir, owner+".json")
}

// loadDelegatedIPAMLease returns owner's cached lease, or nil if missing or unreadable.
func (r *infraIPAllocator) loadDelegatedIPAMLease(owner string) *delegatedIPAMLease {
	path := r.delegatedIPAMLeasePath(owner)
	data, err := os.ReadFile(path)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.logger.Warn("Failed to read cached delegated IPAM lease, ignoring it",
				logfields.Error, err,
				logfields.Path, path,
			)
		}
		return nil
	}

	var lease delegatedIPAMLease
	if err := json.Unmarshal(data, &lease); err != nil {
		r.logger.Warn("Failed to parse cached delegated IPAM lease, ignoring it",
			logfields.Error, err,
			logfields.Path, path,
		)
		return nil
	}
	return &lease
}

// hasDelegatedIPAMLease reports whether owner has a lease file.
func (r *infraIPAllocator) hasDelegatedIPAMLease(owner string) bool {
	_, err := os.Stat(r.delegatedIPAMLeasePath(owner))
	return err == nil
}

func (r *infraIPAllocator) saveDelegatedIPAMLease(owner string, lease delegatedIPAMLease) error {
	path := r.delegatedIPAMLeasePath(owner)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("failed to create delegated IPAM state dir: %w", err)
	}
	data, err := json.Marshal(lease)
	if err != nil {
		return fmt.Errorf("failed to marshal delegated IPAM lease: %w", err)
	}
	if err := renameio.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("failed to write delegated IPAM lease %q: %w", path, err)
	}
	return nil
}

func (r *infraIPAllocator) removeDelegatedIPAMLease(owner string) error {
	if err := os.Remove(r.delegatedIPAMLeasePath(owner)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("failed to remove delegated IPAM lease: %w", err)
	}
	return nil
}
