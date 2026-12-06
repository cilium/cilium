# Copyright Authors of Cilium
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)

include ../Makefile.defs

BPF = bpf_lxc.o bpf_overlay.o bpf_sock.o bpf_host.o bpf_wireguard.o bpf_xdp.o bpf_alignchecker.o

BPF_COMMON_OPTIONS ?= -DENABLE_IPV6=1

# go generate invokes 'go tool', which builds and runs the tool. Build it for
# the host, not the (possibly cross-compiled) target GOARCH.
GO_GENERATE = GOARCH=$(NATIVE_ARCH) $(GO) generate

# Add the ability to override variables
-include Makefile.override

include ./Makefile.bpf

.DEFAULT_GOAL := builder_all
.PHONY: builder_all
builder_all:
	$(ROOT_DIR)/contrib/scripts/builder.sh \
		env MAKEFLAGS="$(filter-out --jobserver-auth=%,$(MAKEFLAGS))" \
		make $(SUBMAKEOPTS) -C bpf all generate

.PHONY: all
all: $(BPF)

.PHONY: testdata
testdata:
	@$(ECHO_CC)
	$(QUIET)${CLANG} ${FLAGS} --target=bpf -Wall -Werror \
	-c ../pkg/alignchecker/testdata/bpf_foo.c \
	-o ../pkg/alignchecker/testdata/bpf_foo.o

.PHONY: generate
generate: $(BPF)
	@$(ECHO_GEN)../pkg/datapath/types
	$(QUIET)$(GO_GENERATE) ../pkg/datapath/types
	@$(ECHO_GEN)../pkg/datapath/config
	$(QUIET)$(GO_GENERATE) ../pkg/datapath/config
	@$(ECHO_GEN)../pkg/datapath/maps
	$(QUIET)$(GO_GENERATE) ../pkg/datapath/maps
	@$(ECHO_GEN)../pkg/datapath/bpf
	$(QUIET)BPF2GO_CC="$(CLANG)" BPF2GO_CFLAGS="$(BPF_COMMON_OPTIONS) $(CLANG_FLAGS)" \
		$(GO_GENERATE) ../pkg/datapath/bpf
	@$(ECHO_GEN)../pkg/datapath/bpf/testprogs
	$(QUIET)BPF2GO_CC="$(CLANG)" BPF2GO_CFLAGS="$(BPF_COMMON_OPTIONS) $(CLANG_FLAGS)" \
		$(GO_GENERATE) ../pkg/datapath/bpf/testprogs

$(BPF): %.o: %.c $(LIB)
	@$(ECHO_CC)
	$(QUIET) ${CLANG} ${BPF_COMMON_OPTIONS} ${CLANG_FLAGS} -c $< -o $@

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
