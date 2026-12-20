# Copyright Authors of Cilium
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)

include ../Makefile.defs

BPF = bpf_lxc.o bpf_overlay.o bpf_sock.o bpf_host.o bpf_wireguard.o bpf_xdp.o
ALIGNCHECKER = ../pkg/alignchecker/bpf_alignchecker.o

# Add the ability to override variables
-include Makefile.override

include ./Makefile.bpf

# Default to rebuilding the datapath and generated Go code in the builder.
# Preferred choice for local development.
.DEFAULT_GOAL := builder
.PHONY: builder
builder:
	$(ROOT_DIR)/contrib/scripts/builder.sh \
		env MAKEFLAGS="$(filter-out --jobserver-auth=%,$(MAKEFLAGS))" \
		make $(SUBMAKEOPTS) -C bpf all generate

.PHONY: all
all: $(BPF) $(ALIGNCHECKER)

.PHONY: testdata
testdata:
	@$(ECHO_CC)
	$(QUIET)${CLANG} ${FLAGS} --target=bpf -Wall -Werror \
	-c ../pkg/alignchecker/testdata/bpf_foo.c \
	-o ../pkg/alignchecker/testdata/bpf_foo.o

.PHONY: generate
generate: $(BPF)
	@$(ECHO_GEN)../pkg/datapath/types
	$(QUIET)$(GO) generate ../pkg/datapath/types
	@$(ECHO_GEN)../pkg/datapath/config
	$(QUIET)$(GO) generate ../pkg/datapath/config
	@$(ECHO_GEN)../pkg/datapath/maps
	$(QUIET)$(GO) generate ../pkg/datapath/maps
	@$(ECHO_GEN)../pkg/datapath/bpf
	$(QUIET)BPF2GO_CC="$(CLANG)" BPF2GO_CFLAGS="$(BPF_COMMON_OPTIONS) $(CLANG_FLAGS)" \
		$(GO) generate ../pkg/datapath/bpf
	@$(ECHO_GEN)../pkg/datapath/bpf/testprogs
	$(QUIET)BPF2GO_CC="$(CLANG)" BPF2GO_CFLAGS="$(BPF_COMMON_OPTIONS) $(CLANG_FLAGS)" \
		$(GO) generate ../pkg/datapath/bpf/testprogs

# Keep each object's effective compiler configuration beside it.
# Secondary expansion sees target-specific options, including Makefile.override.
.DELETE_ON_ERROR:
.SECONDEXPANSION:
shquote = '$(subst ','"'"',$(1))'
bpf-build-config = printf '%s\0' $(call shquote,$(CLANG)) $(call shquote,$(BPF_COMMON_OPTIONS)) $(call shquote,$(CLANG_FLAGS))
bpf-config-changed = $(shell $(bpf-build-config) | cmp -s - $(call shquote,$@.bpf-build) || printf force-bpf-build)
.PHONY: force-bpf-build
force-bpf-build:

$(BPF): %.o: %.c $(LIB) $$(bpf-config-changed)
	@$(ECHO_CC)
	$(QUIET)$(CLANG) $(BPF_COMMON_OPTIONS) $(CLANG_FLAGS) -c $< -o $@
	$(QUIET)$(bpf-build-config) > $(call shquote,$@.bpf-build)
$(ALIGNCHECKER): bpf_alignchecker.c $(LIB) $$(bpf-config-changed)
	@$(ECHO_CC)
	$(QUIET)$(CLANG) $(BPF_COMMON_OPTIONS) $(CLANG_FLAGS) -c $< -o $@
	$(QUIET)$(bpf-build-config) > $(call shquote,$@.bpf-build)
.PHONY: install
install:
.PHONY: install-binary
install-binary:

.PHONY: install-bash-completion
install-bash-completion:

.PHONY: clean
clean:
	@$(ECHO_CLEAN)
	$(QUIET)rm -fr *.o *.ll *.i *.s
	$(QUIET)rm -f $(ALIGNCHECKER) .rebuild_all *.o.bpf-build $(ALIGNCHECKER).bpf-build
	$(QUIET)rm -f $(TARGET)
	$(QUIET)rm -f $(wildcard .cache/clangd/index/*.idx)
	$(QUIET)rm -f compile_commands.json
	$(QUIET)$(MAKE) $(SUBMAKEOPTS) -C tests clean


BEAR_CLI   = $(shell which bear 2> /dev/null)
.PHONY: gen_compile_commands
gen_compile_commands:
ifeq (, $(BEAR_CLI))
	@echo 'Bear cli must be in $$PATH to generate json compilation database'
else
	bear -- make
endif
