# Thin wrapper over ./install. Nothing here builds on its own: every target
# forwards to the installer, so its flags, checks, and errors are unchanged.
#
#   make install                              # same as ./install
#   make install PROFILE=minimal              # ./install minimal
#   make install PREFIX=$HOME/ostadix         # ./install --prefix=$HOME/ostadix
#   make install ARGS="-y --verify"           # extra installer flags
#   make dry-run PROFILE=full                 # ./install full --dry-run
#
# PROFILE, PREFIX and ARGS are the only inputs, and only when given on the make
# command line. A variable of one of those names in the environment is not read
# as an input; it stays in the environment of the installer and the tools it
# runs, unless the same name is also given on the command line. The text of a
# value is taken unexpanded and passed to ./install as single-quoted words, so
# quotes, $, backticks and ; reach the installer as plain characters. A value
# that contains a line break is refused: with errors ignored (make -i), make
# would run the text after it as a command of its own. PROFILE and PREFIX are
# each one argument. ARGS is split on whitespace only, so a value that contains
# spaces needs ./install directly. A PREFIX given empty is passed on empty, so
# the installer refuses it instead of installing in the default place. A
# relative PREFIX is resolved from the directory make runs in.
#
# This covers the text of a value, not how make is told about it. PREFIX:=...,
# PREFIX+=..., PREFIX?=..., PREFIX!=... (GNU make 4.0 and later) and
# definitions placed in MAKEFLAGS or GNUMAKEFLAGS are make syntax and are
# evaluated by make as in any Makefile. The names this file defines for itself
# are marked override, so the command line cannot replace them. Steering make
# itself, for example with -f, --eval, SHELL=, .SHELLFLAGS= or MAKEFILES, is
# outside this.
override cli_only = $(if $(filter command line,$(origin $(1))),$(value $(1)))
# Command-line variables are exported to recipes, and make would expand them to
# do so. Not exporting them keeps a $(shell ...) in a value from running. A
# variable that came from the environment goes back into it unchanged.
ifeq ($(origin PROFILE),command line)
unexport PROFILE
endif
ifeq ($(origin PREFIX),command line)
unexport PREFIX
endif
ifeq ($(origin ARGS),command line)
unexport ARGS
endif
# make also hands its command-line variables to any make that runs below it,
# through MAKEFLAGS. The installer's builds are not meant to receive this
# wrapper's inputs, so none are handed down.
override MAKEOVERRIDES :=

override PROFILE_TEXT := $(call cli_only,PROFILE)
override PREFIX_TEXT := $(call cli_only,PREFIX)
override ARGS_TEXT := $(call cli_only,ARGS)
override PREFIX_GIVEN := $(filter command line,$(origin PREFIX))

# make runs each line of a recipe as its own command, so a line break inside a
# value would end the quoted word and start a command of the value's making.
override define line_break


endef
ifneq ($(findstring $(line_break),$(PROFILE_TEXT)$(PREFIX_TEXT)$(ARGS_TEXT)),)
$(error PROFILE, PREFIX and ARGS cannot contain a line break)
endif

# Single-quote each word, escaping every ' as '\''. The quoting is written out
# at each use instead of in a $(call) macro, because make expands $(call)
# arguments a second time and would evaluate a $( ) inside a value.
override INSTALL_ARGS = $(if $(PROFILE_TEXT),'$(subst ','\'',$(PROFILE_TEXT))') \
	$(if $(PREFIX_GIVEN),--prefix='$(subst ','\'',$(PREFIX_TEXT))') \
	$(foreach word,$(ARGS_TEXT),'$(subst ','\'',$(word))')

.DEFAULT_GOAL := help
.PHONY: help install dry-run check

help:
	@./install --help

install:
	./install $(INSTALL_ARGS)

# The mode flag comes first. After the caller's words, an option at their end
# that takes a value would take the flag as that value, and the run would no
# longer be a dry run or a check.
dry-run:
	./install --dry-run $(INSTALL_ARGS)

check:
	./install --check $(INSTALL_ARGS)
