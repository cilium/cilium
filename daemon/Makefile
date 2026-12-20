# Copyright Authors of Cilium
# SPDX-License-Identifier: Apache-2.0

.DEFAULT_GOAL := all

ROOT_DIR := $(shell dirname "$(realpath $(lastword $(MAKEFILE_LIST)))")

include ${ROOT_DIR}/../Makefile.defs

# Add the ability to override variables
# ROOT_DIR changes to repo root after including Makefile.defs
-include ${ROOT_DIR}/Makefile.override

TARGET := cilium-agent

# The agent and aligncheck targets can be built directly from a clean checkout.
all: $(TARGET)

.PHONY: all aligncheck bpf $(TARGET)

bpf:
	$(QUIET)$(MAKE) $(SUBMAKEOPTS) -C ${ROOT_DIR}/bpf all

# Prevent the agent from being built with mismatching Go and BPF types since it
# can corrupt map data.
#
# Force running the alignchecker in the host's native arch, otherwise it fails
# to run during cross-compilation of the daemon.
aligncheck: bpf
	@$(ECHO_CHECK) alignchecker
	$(QUIET)CGO_ENABLED=0 GOARCH=$(NATIVE_ARCH) $(GO) tool alignchecker $(ROOT_DIR)/pkg/alignchecker/bpf_alignchecker.o

$(TARGET): aligncheck
	@$(ECHO_GO)
	$(QUIET)$(GO_BUILD) -o $(TARGET)

clean:
	@$(ECHO_CLEAN)
	$(QUIET)rm -f $(TARGET)
	$(QUIET)$(GO_CLEAN)

ifeq ("$(PKG_BUILD)","")

install:
	groupadd -f cilium
	$(QUIET)$(INSTALL) -m 0755 -d $(DESTDIR)$(BINDIR)
	$(QUIET)$(INSTALL) -m 0755 $(TARGET) $(DESTDIR)$(BINDIR)

install-binary: install

install-bash-completion:

else

install:
	$(QUIET)$(INSTALL) -m 0755 -d $(DESTDIR)$(BINDIR)
	$(QUIET)$(INSTALL) -m 0755 $(TARGET) $(DESTDIR)$(BINDIR)

install-binary: install

install-bash-completion:

endif
