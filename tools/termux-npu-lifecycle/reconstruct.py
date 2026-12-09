#!/usr/bin/env python3
"""Reconstruct reviewed helper sources, or check an existing deployment.

This never installs, starts, stops or configures a service.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess


PACKAGE = Path(__file__).resolve().parent


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--output', type=Path, help='new directory for reconstructed sources')
    choice.add_argument('--verify-deployment', type=Path, help='read-only final-source hash check')
    args = parser.parse_args()
    manifest = json.loads((PACKAGE / 'manifest.json').read_text())
    if manifest['schema'] != 'ostadix.termux-npu-lifecycle/v1':
        raise SystemExit('Unsupported patch manifest')
    if digest(PACKAGE / 'lifecycle.patch') != manifest['patch_sha256']:
        raise SystemExit('Patch SHA-256 mismatch')
    for name, identities in manifest['files'].items():
        path = Path(name)
        if path.is_absolute() or '..' in path.parts:
            raise SystemExit('Invalid source path')
        if identities['before'] is not None and digest(PACKAGE / 'baseline' / path) != identities['before']:
            raise SystemExit('Baseline SHA-256 mismatch: ' + name)
    output = args.verify_deployment
    if args.output is not None:
        output = args.output
        if output.exists() or output.is_symlink():
            raise SystemExit('Output must be a new directory')
        output.mkdir(parents=True)
        for name, identities in manifest['files'].items():
            if identities['before'] is not None:
                destination = output / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(PACKAGE / 'baseline' / name, destination)
        result = subprocess.run(['patch', '--batch', '--forward', '-p1', '-i',
                                 str(PACKAGE / 'lifecycle.patch')], cwd=output,
                                capture_output=True, text=True)
        if result.returncode:
            raise SystemExit('Patch application failed: ' + result.stderr.strip())
    for name, identities in manifest['files'].items():
        if digest(output / name) != identities['after']:
            raise SystemExit('Final source SHA-256 mismatch: ' + name)
    print(json.dumps({'verified_files': len(manifest['files']),
                      'reconstructed': args.output is not None, 'service_actions': False}))


if __name__ == '__main__':
    main()
