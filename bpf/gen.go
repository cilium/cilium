// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

// This file was not reviewed by a human before submission.

// Package bpf provides Go skeletons containing BPF programs.
package bpf

//go:generate go tool github.com/cilium/ebpf/cmd/bpf2go SockTerm bpf_sock_term.c
//go:generate go tool github.com/cilium/ebpf/cmd/bpf2go Probes bpf_probes.c
