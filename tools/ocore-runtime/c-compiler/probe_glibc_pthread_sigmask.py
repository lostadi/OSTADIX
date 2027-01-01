#!/usr/bin/env python3
"""Build the original glibc pthread_sigmask C action for all three Linux targets.

Use trusted source archives, the matching probe_cxa_atexit.py provider.json
and prepare_linux_tools.py manifest. Requires native Linux x86-64, bubblewrap,
GNU Make, GNU readelf, Clang and the pinned GCC configurations. The recipe
requests static Linux TLS and raw Linux syscall profiles and reuses the
early cross header declarations. The evidence retains unresolved dependencies
including versioned exports. No executable link or target execution. Exit 1
means BLOCKED. Only SIGNAL_PROVIDERS_BLOCKED on all three targets in
pthread-sigmask.json supplies every diagnostic object for comparison.
IMPORT_BLOCKED lacks that object. Exit 2 indicates invalid inputs or evidence.
"""
import importlib.util
from pathlib import Path
import sys


def load(script):
    spec = importlib.util.spec_from_file_location(script, Path(__file__).with_name(script + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


if __name__ == "__main__":
    probe = load("probe_glibc_sighold")
    sys.exit(probe.main(load("check_pthread_sigmask_inputs"), __doc__))
