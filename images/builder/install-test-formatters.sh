#!/bin/bash

# Copyright Authors of Cilium
# SPDX-License-Identifier: Apache-2.0

set -o xtrace
set -o errexit
set -o pipefail
set -o nounset

# renovate: datasource=github-releases depName=mfridman/tparse
go install github.com/mfridman/tparse@2b84221fb8012b73a1447c1129670f476d5afece # v0.20.0
# renovate: datasource=github-releases depName=cilium/go-junit-report
go install github.com/cilium/go-junit-report/v2/cmd/go-junit-report@4cdc5c96cb4e406fccf943536b5bfcae7a0fb826 # v2.3.1
