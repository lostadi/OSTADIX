# Thin wrapper over ./install. Nothing here builds on its own: every target
# forwards to the installer, so its flags, checks, and errors are unchanged.
#
#   make install                              # same as ./install
#   make install PROFILE=minimal              # ./install minimal
#   make install PREFIX=$HOME/ostadix         # ./install --prefix $HOME/ostadix
#   make install ARGS="-y --verify"           # extra installer flags
#   make dry-run PROFILE=full                 # ./install full --dry-run
PROFILE ?=
PREFIX ?=
ARGS ?=

INSTALL_ARGS = $(PROFILE) $(if $(PREFIX),--prefix "$(PREFIX)") $(ARGS)

.DEFAULT_GOAL := help
.PHONY: help install dry-run check

help:
	@./install --help

install:
	./install $(INSTALL_ARGS)

dry-run:
	./install $(INSTALL_ARGS) --dry-run

check:
	./install $(INSTALL_ARGS) --check
