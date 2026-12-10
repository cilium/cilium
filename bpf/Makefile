# Copyright Authors of Cilium
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)

include ../Makefile.defs

BPF_SIMPLE = bpf_alignchecker.o
BPF = bpf_lxc.o bpf_overlay.o bpf_sock.o bpf_host.o bpf_wireguard.o bpf_xdp.o $(BPF_SIMPLE)

KERNEL ?= netnext

BPF_SIMPLE_OPTIONS ?=

# The following option combinations are compile tested
LB_OPTIONS =

# These options are intended to max out the BPF program complexity. it is load
# tested as well.
MAX_BASE_OPTIONS =

ifndef MAX_LB_OPTIONS
MAX_LB_OPTIONS = $(MAX_BASE_OPTIONS)
endif

ifndef MAX_OVERLAY_OPTIONS
MAX_OVERLAY_OPTIONS = $(MAX_BASE_OPTIONS)
endif

HOST_OPTIONS = $(LXC_OPTIONS)

ifndef MAX_HOST_OPTIONS
MAX_HOST_OPTIONS = $(MAX_BASE_OPTIONS)
endif

WIREGUARD_OPTIONS = $(HOST_OPTIONS)

ifndef MAX_WIREGUARD_OPTIONS
MAX_WIREGUARD_OPTIONS = $(MAX_BASE_OPTIONS)
endif

XDP_OPTIONS = $(LB_OPTIONS) -DFROM_HOST:

ifndef MAX_XDP_OPTIONS
MAX_XDP_OPTIONS = $(MAX_BASE_OPTIONS)
endif

# The following option combinations are compile tested
LXC_OPTIONS =

# These options are intended to max out the BPF program complexity. it is load
# tested as well.
ifndef MAX_LXC_OPTIONS
MAX_LXC_OPTIONS = $(MAX_BASE_OPTIONS)
endif

# Add the ability to override variables
-include Makefile.override

include ./Makefile.bpf

.PHONY: all
# Set CILIUM_BUILD_BPF_IN_CONTAINER=1 to use the builder instead of local Clang.
# Check IN_CILIUM_BUILDER_CONTAINER, set by builder.sh, to avoid starting
# another builder from inside one.
ifeq ($(CILIUM_BUILD_BPF_IN_CONTAINER):$(filter 1,$(IN_CILIUM_BUILDER_CONTAINER)),1:)
all:
	$(QUIET)"$(ROOT_DIR)/contrib/scripts/builder.sh" \
		env MAKEFLAGS="$(filter-out --jobserver-auth=%,$(MAKEFLAGS))" \
		make -C bpf all
else
all: bpf_all
endif

.PHONY: bpf_all
bpf_all: $(BPF) generate

.PHONY: build_all
build_all: force
	@$(ECHO_CHECK)/*.c BUILD_PERMUTATIONS=1
	$(QUIET) $(MAKE) $(SUBMAKEOPTS) bpf_all BUILD_PERMUTATIONS=1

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
	$(QUIET)BPF2GO_CC="$(CLANG)" BPF2GO_CFLAGS="$(MAX_OVERLAY_OPTIONS) $(CLANG_FLAGS)" \
		$(GO) generate ../pkg/datapath/bpf
	@$(ECHO_GEN)../pkg/datapath/bpf/testprogs
	$(QUIET)BPF2GO_CC="$(CLANG)" BPF2GO_CFLAGS="$(MAX_OVERLAY_OPTIONS) $(CLANG_FLAGS)" \
		$(GO) generate ../pkg/datapath/bpf/testprogs

$(BPF_SIMPLE): %.o: %.c $(LIB)
	@$(ECHO_CC)
	$(QUIET) ${CLANG} ${BPF_SIMPLE_OPTIONS} ${CLANG_FLAGS} -c $< -o $@

# Hack to get make to replace : with a space
null :=
space := ${null} ${null}

ifneq ($(BUILD_PERMUTATIONS),)
define PERMUTATION_template =
$(1)::
	@$$(ECHO_CC) " [$(subst :,=1$(space),$(2))]"
	$$(QUIET) $${CLANG} $(subst :,=1$(space),$(2)) $${CLANG_FLAGS} -c $(patsubst %.o,%.c,$(1)) -o $(1)
endef
endif

bpf_sock.o:: bpf_sock.c $(LIB)
	@$(ECHO_CC)
	$(QUIET) ${CLANG} ${MAX_LB_OPTIONS} ${CLANG_FLAGS} -c $< -o $@

$(foreach OPTS,$(LB_OPTIONS),$(eval $(call PERMUTATION_template,bpf_sock.o,$(OPTS))))

bpf_sock_term.o:: bpf_sock_term.c $(LIB)
	@$(ECHO_CC)
	$(QUIET) ${CLANG} ${MAX_LB_OPTIONS} ${CLANG_FLAGS} -c $< -o $@

bpf_overlay.o:: bpf_overlay.c $(LIB)
	@$(ECHO_CC)
	$(QUIET) ${CLANG} ${MAX_OVERLAY_OPTIONS} ${CLANG_FLAGS} -c $< -o $@

$(foreach OPTS,$(LB_OPTIONS),$(eval $(call PERMUTATION_template,bpf_overlay.o,$(OPTS))))

bpf_host.o:: bpf_host.c $(LIB)
	@$(ECHO_CC)
	$(QUIET) ${CLANG} ${MAX_HOST_OPTIONS} ${CLANG_FLAGS} -c $< -o $@

$(foreach OPTS,$(HOST_OPTIONS),$(eval $(call PERMUTATION_template,bpf_host.o,$(OPTS))))

bpf_wireguard.o:: bpf_wireguard.c $(LIB)
	@$(ECHO_CC)
	$(QUIET) ${CLANG} ${MAX_WIREGUARD_OPTIONS} ${CLANG_FLAGS} -c $< -o $@

$(foreach OPTS,$(WIREGUARD_OPTIONS),$(eval $(call PERMUTATION_template,bpf_wireguard.o,$(OPTS))))

bpf_xdp.o:: bpf_xdp.c $(LIB)
	@$(ECHO_CC)
	$(QUIET) ${CLANG} ${MAX_XDP_OPTIONS} ${CLANG_FLAGS} -c $< -o $@

$(foreach OPTS,$(XDP_OPTIONS),$(eval $(call PERMUTATION_template,bpf_xdp.o,$(OPTS))))

bpf_lxc.o:: bpf_lxc.c $(LIB)
	@$(ECHO_CC)
	$(QUIET) ${CLANG} ${MAX_LXC_OPTIONS} ${CLANG_FLAGS} -c $< -o $@

$(foreach OPTS,$(LXC_OPTIONS),$(eval $(call PERMUTATION_template,bpf_lxc.o,$(OPTS))))

.PHONY: install-binary
install-binary:

.PHONY: install-bash-completion
install-bash-completion:

.PHONY: clean
clean:
	@$(ECHO_CLEAN)
	$(QUIET)rm -fr *.o *.ll *.i *.s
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
