# Copyright Authors of Cilium
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# This file was not reviewed by a human before submission.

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
	@$(ECHO_GEN).
	$(QUIET)BPF2GO_CC="$(CLANG)" BPF2GO_CFLAGS="$(BPF_COMMON_OPTIONS) $(CLANG_FLAGS)" \
		$(GO) generate .
	@$(ECHO_GEN)../pkg/datapath/bpf/testprogs
	$(QUIET)BPF2GO_CC="$(CLANG)" BPF2GO_CFLAGS="$(BPF_COMMON_OPTIONS) $(CLANG_FLAGS)" \
		$(GO) generate ../pkg/datapath/bpf/testprogs

$(BPF): %.o: %.c $(LIB)
	@$(ECHO_CC)
	$(QUIET) ${CLANG} ${BPF_COMMON_OPTIONS} ${CLANG_FLAGS} -c $< -o $@

$(ALIGNCHECKER): bpf_alignchecker.c $(LIB)
	@$(ECHO_CC)
	$(QUIET) ${CLANG} ${BPF_COMMON_OPTIONS} ${CLANG_FLAGS} -c $< -o $@

# placeholder.o is committed to the tree so that Go tooling can compile
# bpf/embed.go (//go:embed *.o) without building the datapath programs first,
# e.g. in linter jobs, the precheck make target, and plain `go test ./...`
# from a fresh checkout. The object contains no programs or maps and is never
# opened at runtime; consumers look up the real objects by name. It contains
# only the mandatory license variable, so its source is compiled from stdin
# here instead of adding a .c file, which the Go toolchain rejects in a
# non-cgo package directory.
#
# To regenerate, run `make -C bpf placeholder.o` and commit the result.
.PHONY: placeholder.o
placeholder.o:
	@$(ECHO_CC)
	$(QUIET) echo 'char _license[] __attribute__((section("license"), used)) = "Dual BSD/GPL";' \
		| ${CLANG} ${BPF_COMMON_OPTIONS} ${CLANG_FLAGS} -x c - -c -o placeholder.o

.PHONY: install-binary
install-binary:

.PHONY: install-bash-completion
install-bash-completion:

.PHONY: clean
clean:
	@$(ECHO_CLEAN)
	# placeholder.o and the bpf2go-generated probe and sockterm objects are
	# committed to the tree and must survive clean (see the placeholder.o rule)
	$(QUIET)rm -fr $(filter-out placeholder.o probes_%.o sockterm_%.o,$(wildcard *.o)) *.ll *.i *.s
	$(QUIET)rm -f $(ALIGNCHECKER)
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
