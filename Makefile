# Thin wrapper over ./install. Nothing here builds on its own: every target
# forwards to the installer, so its flags, checks, and errors are unchanged.
#
#   make install                              # same as ./install
#   make install PROFILE=minimal              # ./install minimal
#   make install PREFIX=$HOME/ostadix         # ./install --prefix=$HOME/ostadix
#   make install ARGS="-y --verify"           # extra installer flags
#   make dry-run PROFILE=full                 # ./install full --dry-run
#
# PROFILE, PREFIX and ARGS are read only when given on the make command line;
# a variable of the same name in the environment is neither read nor passed on
# to the installer. Their text is taken unexpanded and passed to ./install as
# single-quoted words, so quotes, $, backticks and ; reach the installer as
# plain characters. A value that contains a line break is refused, because make
# would run the text after it as a second command. PROFILE and PREFIX are each
# one argument. ARGS is split on whitespace only, so a value that contains
# spaces needs ./install directly. A PREFIX given empty is passed on empty, so
# the installer refuses it instead of installing in the default place.
#
# This covers the text of a value, not how make is told about it: PREFIX:=...,
# PREFIX!=... and definitions placed in MAKEFLAGS are make syntax and are
# evaluated by make as in any Makefile. A relative PREFIX is resolved from the
# directory make runs in.
cli_only = $(if $(filter command line,$(origin $(1))),$(value $(1)))
# Command-line variables are exported to recipes, and make would expand them to
# do so. Not exporting them keeps a $(shell ...) in a value from running.
unexport PROFILE PREFIX ARGS

PROFILE_TEXT := $(call cli_only,PROFILE)
PREFIX_TEXT := $(call cli_only,PREFIX)
ARGS_TEXT := $(call cli_only,ARGS)
PREFIX_GIVEN := $(filter command line,$(origin PREFIX))

# make runs each line of a recipe as its own command, so a line break inside a
# value would end the quoted word and start a command of the value's making.
define line_break


endef
ifneq ($(findstring $(line_break),$(PROFILE_TEXT)$(PREFIX_TEXT)$(ARGS_TEXT)),)
$(error PROFILE, PREFIX and ARGS cannot contain a line break)
endif

# Single-quote each word, escaping every ' as '\''. The quoting is written out
# at each use instead of in a $(call) macro, because make expands $(call)
# arguments a second time and would evaluate a $( ) inside a value.
INSTALL_ARGS = $(if $(PROFILE_TEXT),'$(subst ','\'',$(PROFILE_TEXT))') \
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
