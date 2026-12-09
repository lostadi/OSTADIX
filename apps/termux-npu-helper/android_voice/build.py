#!/usr/bin/env python3
"""Build the optional Android speech bridge; no install, permission grant or recording."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parent

def tool(name):
    path = shutil.which(name)
    if not path:
        raise SystemExit('Required build tool is missing from PATH: ' + name)
    return path

def run(*args):
    subprocess.run([str(arg) for arg in args], check=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--android-jar', type=Path, required=True)
    parser.add_argument('--keystore', type=Path, required=True)
    parser.add_argument('--alias', default='ostadix')
    parser.add_argument('--generate-key', action='store_true')
    parser.add_argument('--output', type=Path, default=ROOT/'build')
    args = parser.parse_args()
    if not args.android_jar.is_file():
        parser.error('--android-jar must identify an installed SDK platform android.jar')
    if not os.environ.get('OSTADIX_SIGNER_PASSWORD'):
        parser.error('Set OSTADIX_SIGNER_PASSWORD privately; it is passed by environment, never printed')
    if args.generate_key:
        if args.keystore.exists():
            parser.error('Refusing to replace an existing keystore')
        args.keystore.parent.mkdir(parents=True, exist_ok=True)
        old_mask = os.umask(0o077)
        try:
            run(tool('keytool'), '-genkeypair', '-keystore', args.keystore,
                '-storepass:env', 'OSTADIX_SIGNER_PASSWORD', '-keypass:env', 'OSTADIX_SIGNER_PASSWORD',
                '-alias', args.alias, '-dname', 'CN=Ostadix local voice',
                '-keyalg', 'RSA', '-keysize', '2048', '-validity', '3650')
        finally:
            os.umask(old_mask)
    if not args.keystore.is_file():
        parser.error('Provide an existing private keystore, or explicitly use --generate-key')
    args.output.mkdir(parents=True, exist_ok=True)
    classes = args.output/'classes'
    classes.mkdir(exist_ok=True)
    run(tool('javac'), '-source', '8', '-target', '8', '-Xlint:-options',
        '-classpath', args.android_jar, '-d', classes, *sorted(ROOT.glob('src/**/*.java')))
    run(tool('d8'), '--lib', args.android_jar, '--min-api', '33', '--output', args.output,
        *sorted(classes.glob('**/*.class')))
    unsigned = args.output/'unsigned.apk'
    run(tool('aapt2'), 'link', '-I', args.android_jar, '--manifest', ROOT/'AndroidManifest.xml', '-o', unsigned)
    with zipfile.ZipFile(unsigned, 'a') as archive:
        archive.write(args.output/'classes.dex', 'classes.dex', compress_type=zipfile.ZIP_DEFLATED)
    apk = args.output/'ostadix-voice.apk'
    run(tool('apksigner'), 'sign', '--ks', args.keystore, '--ks-key-alias', args.alias,
        '--ks-pass', 'env:OSTADIX_SIGNER_PASSWORD', '--out', apk, unsigned)
    run(tool('apksigner'), 'verify', apk)
    print(apk)

if __name__ == '__main__':
    main()
