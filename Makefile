# Copyright Authors of Cilium
# SPDX-License-Identifier: Apache-2.0

##@ Default
all: precheck build postcheck ## Default make target that perform precheck -> build -> postcheck
	@echo "Build finished."

##@ Build, Install and Test
debug: export NOOPT=1 ## Builds Cilium by disabling inlining, compiler optimizations and without stripping debug symbols, useful for debugging.
debug: export NOSTRIP=1
debug: all

# using $(MAKE) in mac-os for commands wrapped in a
# linux container propagate a non existing path.
# if mac-os, fall back to simply using `make`
MAKE_CONTAINER=$(MAKE)
ifeq ($(shell uname -s),Darwin)
	MAKE_CONTAINER="make"
endif

include Makefile.defs

SUBDIRS_CILIUM_CONTAINER := bpf cilium-dbg daemon cilium-health bugtool hubble tools/mount tools/sysctlfix tools/envoy-bootstrap-locality plugins/cilium-cni
SUBDIR_OPERATOR_CONTAINER := operator
SUBDIR_RELAY_CONTAINER := hubble-relay
SUBDIR_CLUSTERMESH_APISERVER_CONTAINER := clustermesh-apiserver
SUBDIR_STANDALONE_DNS_PROXY_CONTAINER := standalone-dns-proxy

# Add the ability to override variables
-include Makefile.override

# List of subdirectories used for global "make build", "make clean", etc
SUBDIRS := $(SUBDIRS_CILIUM_CONTAINER) $(SUBDIR_OPERATOR_CONTAINER) plugins tools $(SUBDIR_RELAY_CONTAINER) $(SUBDIR_CLUSTERMESH_APISERVER_CONTAINER) cilium-cli

# Filter out any directories where the parent directory is also present, to avoid
# building or cleaning a subdirectory twice.
# For example: The directory "tools" is transformed into a match pattern "tools/%",
# which is then used to filter out items such as "tools/mount" and "tools/sysctlfx"
SUBDIRS := $(filter-out $(foreach dir,$(SUBDIRS),$(dir)/%),$(SUBDIRS))

# The bpf subdir regenerates Go sources under pkg/datapath that every other subdir compiles, so it cannot run alongside them.
SUBDIRS_DATAPATH_GEN := bpf
SUBDIRS_GO := $(filter-out $(SUBDIRS_DATAPATH_GEN),$(SUBDIRS))

# Space-separated list of Go packages to test, equivalent to 'go test' package patterns.
# Because is treated as a Go package pattern, the special '...' sequence is supported,
# meaning 'all subpackages of the given package'.
TESTPKGS ?= ./...

# The only packages a -run "TestPrivileged.*" filter can select from, './'-normalised for go test.
PRIVILEGED_TESTPKGS = $(shell grep -rlE '^func TestPrivileged' --include='*_test.go' \
	--exclude-dir=vendor --exclude-dir=.git . \
	| sed -e 's|/[^/]*$$||' -e 's|^\./||' -e 's|^|./|' | sort -u)

GOTEST_BASE := -timeout 720s
GOTEST_COVER_OPTS += -coverprofile=coverage.out
# generate-cov is the sole consumer of the profile, so stop producing one as well.
ifneq ($(SKIP_COVERAGE),)
GOTEST_COVER_OPTS =
endif
BENCH_EVAL := "."
BENCH ?= $(BENCH_EVAL)
BENCHFLAGS_EVAL := -bench=$(BENCH) -run=^$$ -benchtime=10s
BENCHFLAGS ?= $(BENCHFLAGS_EVAL)
SKIP_KVSTORES ?= false
SKIP_K8S_CODE_GEN_CHECK ?= true
SKIP_CUSTOMVET_CHECK ?= false

JOB_BASE_NAME ?= cilium_test

TEST_LDFLAGS=-ldflags "-X github.com/cilium/cilium/pkg/kvstore.etcdDummyAddress=http://etcd:4002"

TEST_UNITTEST_LDFLAGS=

.PHONY: build
build: ## Builds all the components for Cilium by executing make in the respective sub directories.
	$(QUIET)$(MAKE) $(SUBMAKEOPTS) $(SUBDIRS_DATAPATH_GEN)
	$(QUIET)$(MAKE) $(SUBMAKEOPTS) $(SUBDIRS_GO)

build-container: ## Builds components required for cilium-agent container.
	for i in $(SUBDIRS_CILIUM_CONTAINER); do $(MAKE) $(SUBMAKEOPTS) -C $$i all; done

build-container-operator: ## Builds components required for cilium-operator container.
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_OPERATOR_CONTAINER) all

build-container-operator-generic: ## Builds components required for a cilium-operator generic variant container.
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_OPERATOR_CONTAINER) cilium-operator-generic

build-container-operator-aws: ## Builds components required for a cilium-operator aws variant container.
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_OPERATOR_CONTAINER) cilium-operator-aws

build-container-operator-azure: ## Builds components required for a cilium-operator azure variant container.
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_OPERATOR_CONTAINER) cilium-operator-azure

build-container-operator-alibabacloud: ## Builds components required for a cilium-operator alibabacloud variant container.
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_OPERATOR_CONTAINER) cilium-operator-alibabacloud

build-container-hubble-relay:
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_RELAY_CONTAINER) all

build-container-clustermesh-apiserver: ## Builds components required for the clustermesh-apiserver container.
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_CLUSTERMESH_APISERVER_CONTAINER) all

build-container-standalone-dns-proxy: ## Builds components required for standalone dns proxy container.
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_STANDALONE_DNS_PROXY_CONTAINER) all

$(SUBDIRS): force ## Execute default make target(make all) for the provided subdirectory.
	@ $(MAKE) $(SUBMAKEOPTS) -C $@ all

tests-privileged-only: TESTPKGS = $(PRIVILEGED_TESTPKGS)
tests-privileged-only: ## Run Go only the unit tests that require elevated privileges.
	@$(ECHO_CHECK) running only privileged tests...
	@test -n "$(strip $(TESTPKGS))" || { echo "no package declares a TestPrivileged test"; exit 1; }
	# bpf/bpf.go embeds the datapath objects, so they must exist before compiling the tests.
	$(MAKE) -C bpf all
	PRIVILEGED_TESTS=true PATH=$(PATH):$(ROOT_DIR)/bpf $(GO_TEST) $(TEST_LDFLAGS) \
		$(TESTPKGS) $(GOTEST_BASE) -run "TestPrivileged.*" $(GOTEST_COVER_OPTS) | $(GOTEST_FORMATTER)
	$(MAKE) generate-cov

tests-privileged: ## Run Go tests including ones that require elevated privileges.
	@$(ECHO_CHECK) running privileged tests...
	PRIVILEGED_TESTS=true PATH=$(PATH):$(ROOT_DIR)/bpf $(GO_TEST) $(TEST_LDFLAGS) \
		$(TESTPKGS) $(GOTEST_BASE) $(GOTEST_COVER_OPTS) | $(GOTEST_FORMATTER)
	$(MAKE) generate-cov

start-kvstores: ## Start running kvstores (etcd container) for integration tests.
ifeq ($(SKIP_KVSTORES),false)
	@echo Starting key-value store container...
	-$(QUIET)$(CONTAINER_ENGINE) rm -f "cilium-etcd-test-container" 2> /dev/null
	$(QUIET)$(CONTAINER_ENGINE) run -d \
		-e ETCD_UNSUPPORTED_ARCH=$(GOARCH) \
		--name "cilium-etcd-test-container" \
		-p 4002:4001 \
		$(ETCD_IMAGE) \
		etcd -name etcd0 \
		-advertise-client-urls http://0.0.0.0:4001 \
		-listen-client-urls http://0.0.0.0:4001 \
		-listen-peer-urls http://0.0.0.0:2380 \
		-initial-cluster-token etcd-cluster-1 \
		-initial-cluster-state new
endif

stop-kvstores: ## Forcefully removes running kvstore components (etcd container) for integration tests.
ifeq ($(SKIP_KVSTORES),false)
	$(QUIET)$(CONTAINER_ENGINE) rm -f "cilium-etcd-test-container"
endif

generate-cov: ## Generate HTML coverage report at coverage-all.html.
	-@# Remove generated code from coverage
ifneq ($(SKIP_COVERAGE),)
	@echo "Skipping generate-cov because SKIP_COVERAGE is set."
else
	$(QUIET) grep -Ev '(^github.com/cilium/cilium/api/v1)|(generated.deepcopy.go)|(^github.com/cilium/cilium/pkg/k8s/client/)' \
		coverage.out > coverage.out.tmp
	$(QUIET)$(GO) tool cover -html=coverage.out.tmp -o=coverage-all.html
	$(QUIET) rm coverage.out.tmp
endif
	@rmdir ./daemon/1 ./daemon/1_backup 2> /dev/null || true

integration-tests: start-kvstores ## Run non-privileged Go tests and including ones that are marked as integration tests.
	@$(ECHO_CHECK) running integration tests...
	$(MAKE) -C bpf all
	INTEGRATION_TESTS=true $(GO_TEST) $(TEST_UNITTEST_LDFLAGS) $(TESTPKGS) $(GOTEST_BASE) $(GOTEST_COVER_OPTS) | $(GOTEST_FORMATTER)
	$(MAKE) generate-cov
	$(MAKE) stop-kvstores

bench: start-kvstores ## Run benchmarks for Cilium integration-tests in the repository.
	$(GO_TEST) $(TEST_UNITTEST_LDFLAGS) $(GOTEST_BASE) $(BENCHFLAGS) $(TESTPKGS)
	$(MAKE) stop-kvstores

bench-privileged: ## Run benchmarks for privileged tests.
	PRIVILEGED_TESTS=true $(GO_TEST) $(TEST_UNITTEST_LDFLAGS) $(GOTEST_BASE) $(BENCHFLAGS) $(TESTPKGS)

clean-tags: ## Remove all the tags files from the repository.
	@$(ECHO_CLEAN) tags
	@-rm -f cscope.out cscope.in.out cscope.po.out cscope.files tags

.PHONY: cscope.files
cscope.files: ## Generate cscope.files with the list of all files to generate ctags for.
	@# Argument to -f must be double-quoted since shell removes backslashes that appear
	@# before newlines. Otherwise, backslashes will appear in the output file.
	@go list -f "{{ \$$p := .ImportPath }} \
		{{- range .GoFiles }}{{ printf \"%s/%s\n\" \$$p . }}{{ end }} \
		{{- range .TestGoFiles }}{{ printf \"%s/%s\n\" \$$p . }}{{ end }}" ./... \
		| sed 's#github.com/cilium/cilium/##g' | sort | uniq > cscope.files

	@echo "$(BPF_SRCFILES)" | sed 's/ /\n/g' | sort >> cscope.files

tags: cscope.files ## Generate tags for Go and BPF source files.
	@ctags -L cscope.files
	cscope -R -b -q

clean-container: ## Perform `make clean` for each component required in cilium-agent container.
	-$(QUIET) for i in $(SUBDIRS_CILIUM_CONTAINER); do $(MAKE) $(SUBMAKEOPTS) -C $$i clean; done

clean: ## Perform overall cleanup for Cilium.
	-$(QUIET) for i in $(SUBDIRS); do $(MAKE) $(SUBMAKEOPTS) -C $$i clean; done

veryclean: ## Perform complete cleanup for container engine images(including build cache).
	-$(QUIET) $(CONTAINER_ENGINE) image prune -af
	-$(QUIET) $(CONTAINER_ENGINE) builder prune -af

install-bpf: ## Copies over the BPF source files from bpf/ to /var/lib/cilium/bpf/
	$(QUIET)$(INSTALL) -m 0750 -d $(DESTDIR)$(LOCALSTATEDIR)/lib/cilium
	-rm -rf $(DESTDIR)$(LOCALSTATEDIR)/lib/cilium/bpf/*
	$(foreach bpfsrc,$(BPF_SRCFILES), $(INSTALL) -D -m 0644 $(bpfsrc) $(DESTDIR)$(LOCALSTATEDIR)/lib/cilium/$(bpfsrc);)

install: install-bpf ## Performs install for all the Cilium sub components (daemon, operator, relay etc.)
	$(QUIET)$(INSTALL) -m 0755 -d $(DESTDIR)$(BINDIR)
	for i in $(SUBDIRS); do $(MAKE) $(SUBMAKEOPTS) -C $$i install; done

install-container: install-bpf ## Performs install for all components required for cilium-agent container.
	$(QUIET)$(INSTALL) -m 0755 -d $(DESTDIR)$(BINDIR)
	for i in $(SUBDIRS_CILIUM_CONTAINER); do $(MAKE) $(SUBMAKEOPTS) -C $$i install; done

install-container-binary: install-bpf ## Install binaries for all components required for cilium-agent container.
	$(QUIET)$(INSTALL) -m 0755 -d $(DESTDIR)$(BINDIR)
	for i in $(SUBDIRS_CILIUM_CONTAINER); do $(MAKE) $(SUBMAKEOPTS) -C $$i install-binary; done

install-bash-completion: ## Install bash completion for all components required for cilium-agent container.
	$(QUIET)$(INSTALL) -m 0755 -d $(DESTDIR)$(BINDIR)
	for i in $(SUBDIRS_CILIUM_CONTAINER); do $(MAKE) $(SUBMAKEOPTS) -C $$i install-bash-completion; done

install-container-binary-operator: ## Install binaries for all components required for cilium-operator container.
	$(QUIET)$(INSTALL) -m 0755 -d $(DESTDIR)$(BINDIR)
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_OPERATOR_CONTAINER) install

install-container-binary-operator-generic: ## Install binaries for all components required for cilium-operator generic variant container.
	$(QUIET)$(INSTALL) -m 0755 -d $(DESTDIR)$(BINDIR)
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_OPERATOR_CONTAINER) install-generic

install-container-binary-operator-aws: ## Install binaries for all components required for cilium-operator aws variant container.
	$(QUIET)$(INSTALL) -m 0755 -d $(DESTDIR)$(BINDIR)
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_OPERATOR_CONTAINER) install-aws

install-container-binary-operator-azure: ## Install binaries for all components required for cilium-operator azure variant container.
	$(QUIET)$(INSTALL) -m 0755 -d $(DESTDIR)$(BINDIR)
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_OPERATOR_CONTAINER) install-azure

install-container-binary-operator-alibabacloud: ## Install binaries for all components required for cilium-operator alibabacloud variant container.
	$(QUIET)$(INSTALL) -m 0755 -d $(DESTDIR)$(BINDIR)
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_OPERATOR_CONTAINER) install-alibabacloud

install-container-binary-hubble-relay:
	$(QUIET)$(INSTALL) -m 0755 -d $(DESTDIR)$(BINDIR)
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_RELAY_CONTAINER) install-binary

install-container-binary-clustermesh-apiserver: ## Install binaries for all components required for the clustermesh-apiserver container.
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_CLUSTERMESH_APISERVER_CONTAINER) install-binary

install-container-binary-standalone-dns-proxy: ## Install binaries for all components required for standalone-dns-proxy container.
	$(QUIET)$(INSTALL) -m 0755 -d $(DESTDIR)$(BINDIR)
	$(MAKE) $(SUBMAKEOPTS) -C $(SUBDIR_STANDALONE_DNS_PROXY_CONTAINER) install-binary

# Workaround for not having git in the build environment
# Touch the file only if needed
GIT_VERSION: force
	@if [ "$(GIT_VERSION)" != "`cat 2>/dev/null GIT_VERSION`" ] ; then echo "$(GIT_VERSION)" >GIT_VERSION; fi

check_deps:
	@$(CILIUM_CLI) --help > /dev/null 2>&1 || ( echo "ERROR: '$(CILIUM_CLI)' not found. Please install it." && exit 1)

include Makefile.kind

-include Makefile.docker

manifests: ## Generate K8s manifests e.g. CRD, RBAC etc.
	contrib/scripts/k8s-manifests-gen.sh
	contrib/scripts/gateway-api-crds-sync.sh

.PHONY: generate-apis
generate-apis: generate-api generate-health-api generate-hubble-api generate-operator-api generate-kvstoremesh-api generate-sdp-api generate-datapathplugins-api generate-clustermesh-api
	# Additionally ensure that proto files are formatted consistently.
	$(QUIET) $(MAKE) $(SUBMAKEOPTS) -C api/v1 format

generate-api: api/v1/openapi.yaml ## Generate cilium-agent client, model and server code from openapi spec.
	@$(ECHO_GEN)api/v1/openapi.yaml
	$(QUIET)$(SWAGGER) generate server -s server -a restapi \
		-t api/v1 \
		-f api/v1/openapi.yaml \
		--default-scheme=unix \
		-C api/v1/cilium-server.yml \
		--template-dir api/v1 \
		-r hack/spdx-copyright-header.txt
	$(QUIET)$(SWAGGER) generate client -a restapi \
		-t api/v1 \
		-f api/v1/openapi.yaml \
		-C api/v1/cilium-client.yml \
		-r hack/spdx-copyright-header.txt
	@# go-swagger always emits omitempty, which is a no-op on the struct types
	@# iputil.Addr and iputil.Prefix and on the array type mac.MAC: a zero value
	@# would be marshalled as "" or "00:00:00:00:00:00" instead of being omitted.
	@# omitzero is the appropriate annotation for those.
	$(QUIET)$(SED) -i -E '/[[:space:]]\*?(iputil\.(Addr|Prefix)|mac\.MAC)[[:space:]]+`json:/s/,omitempty"`$$/,omitzero"`/' ./api/v1/models/*.go
	@# sort goimports automatically
	$(QUIET)$(GO) tool golang.org/x/tools/cmd/goimports -w ./api/v1/client ./api/v1/models ./api/v1/server

generate-health-api: api/v1/health/openapi.yaml ## Generate cilium-health client, model and server code from openapi spec.
	@$(ECHO_GEN)api/v1/health/openapi.yaml
	$(QUIET)$(SWAGGER) generate server -s server -a restapi \
		-t api/v1 \
		-t api/v1/health/ \
		-f api/v1/health/openapi.yaml \
		--default-scheme=unix \
		-C api/v1/cilium-server.yml \
		--template-dir api/v1 \
		-r hack/spdx-copyright-header.txt
	$(QUIET)$(SWAGGER) generate client -a restapi \
		-t api/v1 \
		-t api/v1/health/ \
		-f api/v1/health/openapi.yaml \
		-C api/v1/cilium-client.yml \
		-r hack/spdx-copyright-header.txt
	@# rewrite omitempty to omitzero on iputil and mac fields, see generate-api
	$(QUIET)$(SED) -i -E '/[[:space:]]\*?(iputil\.(Addr|Prefix)|mac\.MAC)[[:space:]]+`json:/s/,omitempty"`$$/,omitzero"`/' ./api/v1/health/models/*.go
	@# sort goimports automatically
	$(QUIET)$(GO) tool golang.org/x/tools/cmd/goimports -w ./api/v1/health

generate-operator-api: api/v1/operator/openapi.yaml ## Generate cilium-operator client, model and server code from openapi spec.
	@$(ECHO_GEN)api/v1/operator/openapi.yaml
	$(QUIET)$(SWAGGER) generate server -s server -a restapi \
		-t api/v1 \
		-t api/v1/operator/ \
		-f api/v1/operator/openapi.yaml \
		--default-scheme=http \
		-C api/v1/cilium-server.yml \
		--template-dir api/v1 \
		-r hack/spdx-copyright-header.txt
	$(QUIET)$(SWAGGER) generate client -a restapi \
		-t api/v1 \
		-t api/v1/operator/ \
		-f api/v1/operator/openapi.yaml \
		-C api/v1/cilium-client.yml \
		-r hack/spdx-copyright-header.txt
	@# rewrite omitempty to omitzero on iputil and mac fields, see generate-api
	$(QUIET)$(SED) -i -E '/[[:space:]]\*?(iputil\.(Addr|Prefix)|mac\.MAC)[[:space:]]+`json:/s/,omitempty"`$$/,omitzero"`/' ./api/v1/operator/models/*.go
	@# sort goimports automatically
	$(QUIET)$(GO) tool golang.org/x/tools/cmd/goimports -w ./api/v1/operator

generate-kvstoremesh-api: api/v1/kvstoremesh/openapi.yaml ## Generate kvstoremesh client, model and server code from openapi spec.
	@$(ECHO_GEN)api/v1/kvstoremesh/openapi.yaml
	$(QUIET)$(SWAGGER) generate server -s server -a restapi \
		-t api/v1 \
		-t api/v1/kvstoremesh/ \
		-f api/v1/kvstoremesh/openapi.yaml \
		--default-scheme=http \
		-C api/v1/cilium-server.yml \
		--template-dir api/v1 \
		-r hack/spdx-copyright-header.txt
	$(QUIET)$(SWAGGER) generate client -a restapi \
		-t api/v1 \
		-t api/v1/kvstoremesh/ \
		-f api/v1/kvstoremesh/openapi.yaml \
		-C api/v1/cilium-client.yml \
		-r hack/spdx-copyright-header.txt
	@# rewrite omitempty to omitzero on iputil and mac fields, see generate-api
	$(QUIET)$(SED) -i -E '/[[:space:]]\*?(iputil\.(Addr|Prefix)|mac\.MAC)[[:space:]]+`json:/s/,omitempty"`$$/,omitzero"`/' ./api/v1/kvstoremesh/models/*.go
	@# sort goimports automatically
	$(QUIET)$(GO) tool golang.org/x/tools/cmd/goimports -w ./api/v1/kvstoremesh

generate-hubble-api: api/v1/flow/flow.proto api/v1/peer/peer.proto api/v1/observer/observer.proto api/v1/relay/relay.proto ## Generate hubble proto Go sources.
	$(QUIET) $(MAKE) $(SUBMAKEOPTS) -C api/v1

generate-ztunnel-api: pkg/ztunnel/pb/ca_ztunnel.proto pkg/ztunnel/pb/workload_ztunnel.proto pkg/ztunnel/pb/zds_ztunnel.proto
	$(QUIET) $(MAKE) $(SUBMAKEOPTS) -C pkg/ztunnel/pb

generate-sdp-api: api/v1/standalone-dns-proxy/standalone-dns-proxy.proto
	$(QUIET) $(MAKE) $(SUBMAKEOPTS) -C api/v1

generate-datapathplugins-api:
	$(QUIET) $(MAKE) $(SUBMAKEOPTS) -C api/v1

define generate_k8s_protobuf
	$(GO) install k8s.io/code-generator/cmd/go-to-protobuf/protoc-gen-gogo && \
	$(GO) install golang.org/x/tools/cmd/goimports && \
	$(GO) tool k8s.io/code-generator/cmd/go-to-protobuf \
		--apimachinery-packages='-k8s.io/apimachinery/pkg/util/intstr,$\
                                -k8s.io/apimachinery/pkg/api/resource,$\
                                -k8s.io/apimachinery/pkg/runtime/schema,$\
                                -k8s.io/apimachinery/pkg/runtime,$\
                                -k8s.io/apimachinery/pkg/apis/meta/v1,$\
                                -k8s.io/apimachinery/pkg/apis/meta/v1beta1'\
		--drop-embedded-fields="github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1.TypeMeta" \
		--proto-import="$$PWD" \
		--proto-import="$$PWD/vendor" \
		--proto-import="$$PWD/tools/protobuf" \
		--packages=$(subst $(newline),$(comma),$(1)) \
		--go-header-file "$$PWD/hack/custom-boilerplate.go.txt" \
		--output-dir=$$GOPATH/src
endef

define K8S_PROTO_PACKAGES
github.com/cilium/cilium/pkg/k8s/slim/k8s/api/core/v1
github.com/cilium/cilium/pkg/k8s/slim/k8s/api/discovery/v1
github.com/cilium/cilium/pkg/k8s/slim/k8s/api/networking/v1
github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1
github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/meta/v1beta1
github.com/cilium/cilium/pkg/k8s/slim/k8s/apis/util/intstr
endef

define CLUSTERMESH_PROTO_PACKAGES
-github.com/cilium/cilium/pkg/k8s/slim/k8s/api/discovery/v1
github.com/cilium/cilium/pkg/clustermesh/types/endpointslice/internal
endef

.PHONY: generate-clustermesh-api-local
generate-clustermesh-api-local:
	$(ASSERT_CILIUM_MODULE)

	$(eval TMPDIR := $(shell mktemp -d -t cilium.tmpXXXXXXXX))

	$(QUIET) $(call generate_k8s_protobuf,${CLUSTERMESH_PROTO_PACKAGES},"$(TMPDIR)")

	$(QUIET) rm -rf "$(TMPDIR)"

.PHONY: generate-clustermesh-api
generate-clustermesh-api:
	contrib/scripts/builder.sh \
		$(MAKE_CONTAINER) -C /go/src/github.com/cilium/cilium/ generate-clustermesh-api-local

.PHONY: generate-k8s-api-local
generate-k8s-api-local:
	$(ASSERT_CILIUM_MODULE)

	$(eval TMPDIR := $(shell mktemp -d -t cilium.tmpXXXXXXXX))

	$(QUIET) $(call generate_k8s_protobuf,${K8S_PROTO_PACKAGES},"$(TMPDIR)")
	$(QUIET) contrib/scripts/k8s-code-gen.sh "$(TMPDIR)"

	$(QUIET) rm -rf "$(TMPDIR)"

.PHONY: generate-k8s-api
generate-k8s-api: ## Generate Cilium k8s API client, deepcopy and deepequal Go sources.
	@$(ECHO_DOCKER)
	contrib/scripts/builder.sh \
		$(MAKE_CONTAINER) -C /go/src/github.com/cilium/cilium/ generate-k8s-api-local V=$(V)

.PHONY: generate-bpf
generate-bpf: ## Generate config structs from BPF objects using dpgen and Go skeletons with bpf2go
	@$(ECHO_DOCKER)
	contrib/scripts/builder.sh \
		$(MAKE_CONTAINER) -C /go/src/github.com/cilium/cilium/bpf generate V=$(V)
	contrib/scripts/builder.sh \
		$(MAKE_CONTAINER) -C /go/src/github.com/cilium/cilium/examples/datapath-plugin generate V=$(V)
	@$(ECHO_CHECK) bpf-skel
	$(QUIET)git status bpf/ pkg/ --porcelain

check-k8s-clusterrole: ## Ensures there is no diff between preflight's clusterrole and runtime's clusterrole.
	./contrib/scripts/check-preflight-clusterrole.sh

##@ Development
reload: ## Reload cilium-agent and systemd service after installing built binaries.
	sudo systemctl stop cilium
	sudo $(MAKE) install
	sudo systemctl start cilium
	sleep 6
	cilium status

release: ## Perform a Git release for Cilium.
	@echo "Visit https://github.com/cilium/release/issues/new/choose to initiate the release process."

gofmt: ## Run gofmt on Go source files in the repository.
	$(QUIET)$(GO) fmt ./...

govet: ## Run govet on Go source files in the repository.
	@$(ECHO_CHECK) vetting all packages...
	$(QUIET) $(GO_VET) ./...

.PHONY: custom-lint metrics-lint cloud-dep-check statedb-lint
custom-lint: metrics-lint statedb-lint cloud-dep-check ## Run extra local linters

metrics-lint:
	$(ECHO_CHECK) metricslint
	$(QUIET)$(MAKE) -C tools/metricslint
	$(QUIET)tools/metricslint/metricslint ./...

cloud-dep-check:
	$(ECHO_CHECK) cloud-dep-check
	$(QUIET)$(MAKE) -C tools/cloud-dep-check
	$(QUIET)tools/cloud-dep-check/cilium-cloud-dep-check -root .

statedb-lint:
	$(ECHO_CHECK) statedblint
	$(QUIET)$(MAKE) -C tools/statedblint
	$(QUIET)tools/statedblint/statedblint ./...

golangci-lint: ## Run golangci-lint
ifneq (,$(findstring $(GOLANGCILINT_WANT_VERSION:v%=%),$(GOLANGCILINT_VERSION)))
	@$(ECHO_CHECK) golangci-lint $(GOLANGCI_LINT_ARGS)
	$(QUIET) ./contrib/scripts/golangci-lint.sh $(GOLANGCI_LINT_ARGS)
else
	$(QUIET) $(CONTAINER_ENGINE) run --rm -ti -v `pwd`:/app -w /app \
	docker.io/golangci/golangci-lint:$(GOLANGCILINT_WANT_VERSION)@$(GOLANGCILINT_IMAGE_SHA) \
	./contrib/scripts/golangci-lint.sh $(GOLANGCI_LINT_ARGS)
endif

golangci-lint-fix: ## Run golangci-lint to automatically fix warnings
	$(QUIET)$(MAKE) golangci-lint GOLANGCI_LINT_ARGS="--fix"

.PHONY: lint
lint: golangci-lint custom-lint

lint-fix: golangci-lint-fix

check-permissions: ## Check if files are not executable expect for allowlisted files. \
	# This can happen especially when someone is developing on a Windows machine
	find ./ -executable -type f | grep -Ev "\.git|\.sh|\.py" > ./executables.txt
	diff <(sort ./executables.txt) <(sort ./contrib/executable_list.txt)

check-microk8s: ## Validate if microk8s is ready to install cilium.
	@$(ECHO_CHECK) microk8s is ready...
	$(QUIET)microk8s.status >/dev/null \
		|| (echo "Error: Microk8s is not running" && exit 1)

LOCAL_IMAGE_TAG=local
microk8s: export DOCKER_REGISTRY=localhost:32000
microk8s: export LOCAL_AGENT_IMAGE=$(DOCKER_REGISTRY)/$(DOCKER_DEV_ACCOUNT)/cilium-dev:$(LOCAL_IMAGE_TAG)
microk8s: export LOCAL_OPERATOR_IMAGE=$(DOCKER_REGISTRY)/$(DOCKER_DEV_ACCOUNT)/operator:$(LOCAL_IMAGE_TAG)
microk8s: check-microk8s ## Build cilium-dev docker image and import to microk8s
	$(QUIET)$(MAKE) dev-docker-image DOCKER_IMAGE_TAG=$(LOCAL_IMAGE_TAG)
	@echo "  DEPLOY image to microk8s ($(LOCAL_AGENT_IMAGE))"
	$(QUIET)./contrib/scripts/microk8s-import.sh $(LOCAL_AGENT_IMAGE)
	$(QUIET)$(MAKE) dev-docker-operator-image DOCKER_IMAGE_TAG=$(LOCAL_IMAGE_TAG)
	@echo "  DEPLOY image to microk8s ($(LOCAL_OPERATOR_IMAGE))"
	$(QUIET)./contrib/scripts/microk8s-import.sh $(LOCAL_OPERATOR_IMAGE)

.PHONY: check-fuzz
check-fuzz: # Check that fuzzers are added to the tree correctly.
	@$(ECHO_CHECK) contrib/scripts/check-fuzz.sh
	$(QUIET) contrib/scripts/check-fuzz.sh

.PHONY: fuzz
ifneq ($(V),0)
fuzz: export DEBUG=1
endif
ifneq ($(GOTEST_FORMATTER),cat)
fuzz: export FUZZ_ARGS=-json
endif
fuzz: check-fuzz # Run fuzzer tests briefly for FUZZ_TIME seconds
	@$(ECHO_CHECK) go-fuzz
	./test/fuzzing/go-fuzz.sh | $(GOTEST_FORMATTER)

precheck: ## Peform build precheck for the source code.
	# Go tooling loads bpf/bpf.go, which embeds the generated datapath objects.
	contrib/scripts/builder.sh make --quiet -C bpf all -j "$$(nproc)"
ifeq ($(SKIP_K8S_CODE_GEN_CHECK),false)
	@$(ECHO_CHECK) contrib/scripts/check-k8s-code-gen.sh
	$(QUIET) contrib/scripts/check-k8s-code-gen.sh
endif
	@$(ECHO_CHECK) contrib/scripts/check-fmt.sh
	$(QUIET) contrib/scripts/check-fmt.sh
	@$(ECHO_CHECK) contrib/scripts/check-log-newlines.sh
	$(QUIET) contrib/scripts/check-log-newlines.sh
	@$(ECHO_CHECK) contrib/scripts/check-viper.sh
	$(QUIET) contrib/scripts/check-viper.sh
ifeq ($(SKIP_CUSTOMVET_CHECK),false)
	@$(ECHO_CHECK) contrib/scripts/custom-vet-check.sh
	$(QUIET) contrib/scripts/custom-vet-check.sh
endif
	@$(ECHO_CHECK) contrib/scripts/check-go-testdata.sh
	$(QUIET) contrib/scripts/check-go-testdata.sh
	@$(ECHO_CHECK) contrib/scripts/check-go-test-tags.sh
	$(QUIET) contrib/scripts/check-go-test-tags.sh
	@$(ECHO_CHECK) contrib/scripts/check-source-info.sh
	$(QUIET) contrib/scripts/check-source-info.sh
	@$(ECHO_CHECK) contrib/scripts/check-legacy-header-guard.sh
	$(QUIET) contrib/scripts/check-legacy-header-guard.sh
	@$(ECHO_CHECK) contrib/scripts/check-datapathconfig.sh
	$(QUIET) contrib/scripts/check-datapathconfig.sh
	@$(ECHO_CHECK) $(GO) run ./tools/slogloggercheck .
	$(QUIET)$(GO) run ./tools/slogloggercheck .
	$(MAKE) check-fuzz

pprof-heap: ## Get Go pprof heap profile.
	$(QUIET)$(GO) tool pprof http://localhost:6060/debug/pprof/heap

pprof-profile: ## Get Go pprof profile.
	$(QUIET)$(GO) tool pprof http://localhost:6060/debug/pprof/profile

pprof-block: ## Get Go pprof block profile.
	$(QUIET)$(GO) tool pprof http://localhost:6060/debug/pprof/block

pprof-trace-5s: ## Get Go pprof trace for a duration of 5 seconds.
	curl http://localhost:6060/debug/pprof/trace?seconds=5

pprof-mutex: ## Get Go pprof mutex profile.
	$(QUIET)$(GO) tool pprof http://localhost:6060/debug/pprof/mutex

update-authors: ## Update AUTHORS file for Cilium repository.
	@echo "Updating AUTHORS file..."
	@echo "The following people, in alphabetical order, have either authored or signed" > AUTHORS
	@echo "off on commits in the Cilium repository:" >> AUTHORS
	@echo "" >> AUTHORS
	@contrib/scripts/extract_authors.sh >> AUTHORS
	@cat .authors.aux >> AUTHORS

generate-crd-docs: ## Generate CRD List for documentation
	$(QUIET)$(GO) run ./tools/crdlistgen

test-docs: ## Build HTML documentation.
	$(MAKE) -C Documentation html

render-docs: ## Run server with live preview to render documentation.
	$(MAKE) -C Documentation live-preview

manpages: ## Generate manpage for Cilium CLI.
	-rm -r man
	mkdir -p man
	cilium cmdman -d man

install-manpages: ## Install manpages the Cilium CLI.
	cp man/* /usr/local/share/man/man1/
	mandb

postcheck: build ## Run Cilium build postcheck (update-cmdref, build documentation etc.).
	$(QUIET) SKIP_BUILD=true $(MAKE) $(SUBMAKEOPTS) -C Documentation check

licenses-all: ## Generate file with all the License from dependencies.
	@$(GO) run ./tools/licensegen > LICENSE.all || ( rm -f LICENSE.all ; false )

dev-doctor: ## Run Cilium dev-doctor to validate local development environment.
	$(QUIET)$(GO) version 2>/dev/null || ( echo "go not found, see https://golang.org/doc/install" ; false )
	$(QUIET)$(GO) run ./tools/dev-doctor

help: ## Display help for the Makefile, from https://www.thapaliya.com/en/writings/well-documented-makefiles/.
	$(call print_help_from_makefile)
	@# There is also a list of target we have to manually put the information about.
	@# These are templated targets.
	$(call print_help_line,"docker-cilium-image","Build cilium-agent docker image")
	$(call print_help_line,"dev-docker-image","Build cilium-agent development docker image")
	$(call print_help_line,"dev-docker-image-debug","Build cilium-agent development docker debug image")
	$(call print_help_line,"docker-hubble-relay-image","Build hubble-relay docker image")
	$(call print_help_line,"docker-clustermesh-apiserver-image","Build docker image for Cilium clustermesh APIServer")
	$(call print_help_line,"docker-operator-image","Build cilium-operator docker image")
	$(call print_help_line,"docker-operator-*-image","Build platform specific cilium-operator images(alibabacloud, aws, azure, generic)")
	$(call print_help_line,"dev-docker-operator-*-image-debug","Build platform specific cilium-operator debug images(alibabacloud, aws, azure, generic)")
	$(call print_help_line,"docker-*-image-unstripped","Build unstripped version of above docker images(cilium, hubble-relay, operator etc.)")
	$(call print_help_line,"docker-standalone-dns-proxy-image","Build standalone DNS proxy docker image")

.PHONY: help clean clean-container dev-doctor force generate-api generate-health-api generate-operator-api generate-kvstoremesh-api generate-hubble-api generate-sdp-api install licenses-all veryclean run_bpf_tests run-builder gateway-api-conformance mcs-api-conformance kcnp-conformance kcnp-conformance-report
force :;

KIND_NET_CIDR ?= $(shell docker network inspect kind-cilium -f '{{json .IPAM.Config}}' | jq -r '.[] | select(.Subnet | test("^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+")) | .Subnet')
GATEWAY_API_CONFORMANCE_USABLE_NETWORK_ADDRESSES?=$(shell echo ${KIND_NET_CIDR} | sed "s@0.0/16@255.206@")
GATEWAY_API_CONFORMANCE_UNUSABLE_NETWORK_ADDRESSES?=$(shell echo ${KIND_NET_CIDR} | sed "s@0.0/16@255.216@")
GATEWAY_API_CONFORMANCE_TEST_NAME ?= TestConformance
GATEWAY_API_DIR ?=
gateway-api-conformance: ## Run Gateway API conformance tests.
	@$(ECHO_CHECK) running Gateway API conformance tests...
	$(QUIET)set -e; \
	modfile_flags=; \
	if [ -n "$(GATEWAY_API_DIR)" ]; then \
		if [ ! -f "$(GATEWAY_API_DIR)/go.mod" ] || [ ! -f "$(GATEWAY_API_DIR)/conformance/go.mod" ]; then \
			echo "GATEWAY_API_DIR must contain go.mod and conformance/go.mod" >&2; \
			exit 1; \
		fi; \
		gateway_api_dir="$$(cd "$(GATEWAY_API_DIR)" && pwd)"; \
		tmpdir="$$(mktemp -d)"; \
		trap 'rm -rf "$$tmpdir"' EXIT; \
		cp "$(CURDIR)/go.mod" "$$tmpdir/cilium.mod"; \
		cp "$(CURDIR)/go.sum" "$$tmpdir/cilium.sum"; \
		$(GO) mod edit -modfile="$$tmpdir/cilium.mod" \
			-replace=sigs.k8s.io/gateway-api="$$gateway_api_dir" \
			-replace=sigs.k8s.io/gateway-api/conformance="$$gateway_api_dir/conformance"; \
		modfile_flags="-mod=mod -modfile=$$tmpdir/cilium.mod"; \
	fi; \
	GATEWAY_API_CONFORMANCE_TESTS=1 \
	$(GO_TEST) $(GO_TEST_FLAGS) $$modfile_flags -p 4 -v ./operator/pkg/gateway-api \
		$(GATEWAY_TEST_FLAGS) \
		-test.run $(GATEWAY_API_CONFORMANCE_TEST_NAME) \
		-test.timeout=29m \
		--gateway-class cilium \
		--all-features \
		--allow-crds-mismatch\
		--cleanup-base-resources=false \
	| $(GOTEST_FORMATTER)

CILIUM_VERSION ?= $(shell git describe --tags --exact-match 2>/dev/null || echo "v.0.0.0-`git --no-pager log -1 --pretty='format:%cd-%h' --date='format:%Y%m%d%H%M%S'`" )
gateway-api-conformance-report: ## Run Gateway API conformance tests with a conformance report.
	@$(ECHO_CHECK) running Gateway API conformance tests with conformance report...
	GATEWAY_API_CONFORMANCE_TESTS=1 \
	GATEWAY_API_CONFORMANCE_USABLE_NETWORK_ADDRESSES=$(GATEWAY_API_CONFORMANCE_USABLE_NETWORK_ADDRESSES) \
	GATEWAY_API_CONFORMANCE_UNUSABLE_NETWORK_ADDRESSES=$(GATEWAY_API_CONFORMANCE_UNUSABLE_NETWORK_ADDRESSES) \
	$(GO_TEST) $(GO_TEST_FLAGS) -p 4 -v ./operator/pkg/gateway-api \
		$(GATEWAY_TEST_FLAGS) \
		-test.run $(GATEWAY_API_CONFORMANCE_TEST_NAME) \
		-test.timeout=29m \
		--gateway-class cilium \
		--all-features \
		--allow-crds-mismatch\
		--cleanup-base-resources=true \
		--organization cilium \
		--project cilium \
		--url https://github.com/cilium/cilium \
		--version $(CILIUM_VERSION) \
		--contact https://github.com/cilium/community/blob/main/roles/Maintainers.md \
		--conformance-profiles GATEWAY-HTTP,GATEWAY-TLS,GATEWAY-GRPC,GATEWAY-TCP,GATEWAY-UDP,MESH-HTTP,MESH-GRPC \
		--report-output=$(CURDIR)/gateway-api-conformance-report.yaml \
	| $(GOTEST_FORMATTER)

MCS_API_CONFORMANCE_TEST_NAME ?= TestConformance
mcs-api-conformance: ## Run MCS-API conformance tests.
	@$(ECHO_CHECK) running MCS-API conformance tests...
	MCS_API_CONFORMANCE_TESTS=1 \
	$(GO_TEST) $(GO_TEST_FLAGS) -p 4 -v ./pkg/clustermesh/mcsapi/conformance \
		-organization Cilium -project Cilium -url 'https://cilium.io/' \
		-version "$(VERSION)"  \
		$(MCS_API_TEST_FLAGS) \
		-test.run $(MCS_API_CONFORMANCE_TEST_NAME) \
	| $(GOTEST_FORMATTER)

KCNP_CONFORMANCE_TEST_NAME ?= TestConformance
KCNP_EXPERIMENTAL ?= false
# The PodSelector tests select pods by the statefulset.kubernetes.io/pod-name
# label, which Cilium excludes from security identities by default.
KCNP_SKIP_TESTS ?= CNPAdminTierPodSelector,CNPBaselineTierPodSelector
# Allow for identity allocation and policy regeneration after label changes.
KCNP_POKE_TIMEOUT ?= 20s
KCNP_TEST_FLAGS ?= $(if $(filter true,$(KCNP_EXPERIMENTAL)),--experimental-features) \
	$(if $(KCNP_SKIP_TESTS),--skip-tests=$(KCNP_SKIP_TESTS)) \
	$(if $(KCNP_POKE_TIMEOUT),--poke-timeout=$(KCNP_POKE_TIMEOUT))
kcnp-conformance: ## Run kCNP conformance tests.
	@$(ECHO_CHECK) running kCNP conformance tests...
	KCNP_CONFORMANCE_TESTS=1 \
	$(GO_TEST) $(GO_TEST_FLAGS) -p 4 -v ./pkg/policy/k8s/conformance \
		$(KCNP_TEST_FLAGS) \
		-test.run $(KCNP_CONFORMANCE_TEST_NAME) \
		-test.timeout=29m \
		--cleanup-base-resources=false \
	| $(GOTEST_FORMATTER)

kcnp-conformance-report: ## Run kCNP conformance tests with a conformance report.
	@$(ECHO_CHECK) running kCNP conformance tests with conformance report...
	KCNP_CONFORMANCE_TESTS=1 \
	$(GO_TEST) $(GO_TEST_FLAGS) -p 4 -v ./pkg/policy/k8s/conformance \
		$(KCNP_TEST_FLAGS) \
		-test.run $(KCNP_CONFORMANCE_TEST_NAME) \
		-test.timeout=29m \
		--cleanup-base-resources=true \
		--organization cilium \
		--project cilium \
		--url github.com/cilium/cilium \
		--version $(CILIUM_VERSION) \
		--contact https://github.com/cilium/community/blob/main/roles/Maintainers.md \
		--additional-info https://github.com/cilium/cilium/blob/main/.github/workflows/conformance-kcnp.yaml \
		--conformance-profiles ClusterNetworkPolicy \
		--report-output=$(CURDIR)/kcnp-conformance-report.yaml \
	| $(GOTEST_FORMATTER)

BPF_TEST ?=
BPF_TEST_DUMP_CTX ?=
BPF_TEST_FLAGS ?=
SUDO ?= sudo -E

run_bpf_tests: ## Build and run the BPF unit tests using the cilium-builder container image.
	contrib/scripts/builder.sh \
		env MAKEFLAGS="$(filter-out --jobserver-auth=%,$(MAKEFLAGS))" \
		make $(SUBMAKEOPTS) -C bpf/tests/ all
	$(GO) test ./bpf/tests/bpftest \
		-bpf-test-path $(ROOT_DIR)/bpf/tests \
		-exec "$(SUDO)" \
		$(GO_TEST_FLAGS) \
		$(and $(filter 1,$(V)),-test.v) \
		$(and $(RUN),-run $(RUN)) \
		$(and $(BPF_TEST_DUMP_CTX),-dump-ctx) \
		$(and $(BPF_TEST),-test $(BPF_TEST)) \
		$(BPF_TEST_FLAGS) \
	| $(GOTEST_FORMATTER)

run-builder: ## Drop into a shell inside a container running the cilium-builder image.
	DOCKER_ARGS="-it" contrib/scripts/builder.sh bash

.PHONY: renovate-local
renovate-local: ## Run a local linter for the renovate configuration
	@echo "Running renovate --platform=local"
	@$(CONTAINER_ENGINE) run --rm -ti \
		-e LOG_LEVEL=debug \
		-e GITHUB_COM_TOKEN="$(RENOVATE_GITHUB_COM_TOKEN)" \
		-v /tmp:/tmp \
		-v $(ROOT_DIR):/usr/src/app \
		docker.io/renovate/renovate:latest \
			renovate --platform=local
