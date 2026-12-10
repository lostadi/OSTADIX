#!/usr/bin/env python3
"""Check or provision Google-only Nano residency credentials; never print secrets.

Run as authorized root in Android's mount namespace. The default is read-only.
The caller must independently review/install the checker and helper first.
"""
import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess

CHECKER = Path('/data/adb/ostadix/kernel/ostadix-process-identity')
CLIENT_NAME = 'ostadix-nano-residency.json'
PACKAGES = ('com.termux', 'com.google.android.googlequicksearchbox', 'com.google.android.aicore')


class ConfigurationError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise ConfigurationError(message)


def label(path):
    if hasattr(os, 'getxattr'):
        return os.getxattr(path, 'security.selinux').decode().rstrip('\0')
    target = '/proc/self/fd/' + str(path) if isinstance(path, int) else str(path)
    return subprocess.check_output(['/system/bin/stat', '-L', '-c', '%C', target],
                                   pass_fds=(path,) if isinstance(path, int) else (),
                                   text=True, timeout=10).strip()


def set_label(path, value):
    if hasattr(os, 'setxattr'):
        os.setxattr(path, 'security.selinux', value.encode())
    else:
        target = '/proc/self/fd/' + str(path) if isinstance(path, int) else str(path)
        subprocess.run(['/system/bin/chcon', value, target], check=True,
                       pass_fds=(path,) if isinstance(path, int) else (),
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)


def package_uid(package):
    result = subprocess.check_output(['/system/bin/cmd', 'package', 'list', 'packages',
                                      '-U', package], text=True, timeout=15)
    found = re.findall(r'^package:' + re.escape(package) + r' uid:([0-9]+)$', result, re.M)
    require(len(found) == 1, 'Installed package UID is unavailable')
    uid = int(found[0])
    require(10000 <= uid <= 0xffffffff, 'Installed application UID is invalid')
    return uid


def directory(path, uid, private=False):
    require(path.is_absolute(), 'Paths must be absolute')
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and info.st_gid == uid,
            'Directory owner/type mismatch')
    require(not info.st_mode & 0o002 and (not private or not info.st_mode & 0o077),
            'Directory permissions are not private enough')
    return info


def regular_bytes(path, uid, private=True, limit=65536, dir_fd=None):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_gid == uid,
                'Configuration owner/type mismatch')
        require(not info.st_mode & (0o077 if private else 0o022),
                'Configuration permissions are not private enough')
        require(info.st_nlink == 1 and info.st_size <= limit, 'File alias or size is invalid')
        with os.fdopen(descriptor, 'rb', closefd=False) as stream:
            content = stream.read(limit + 1)
        require(len(content) <= limit, 'File exceeds size bound')
        return content
    finally:
        os.close(descriptor)


def read_json(path, uid):
    content = regular_bytes(path, uid)
    try:
        value = json.loads(content)
    except (ValueError, UnicodeError) as error:
        raise ConfigurationError('Configuration is not valid JSON') from error
    require(isinstance(value, dict), 'Configuration must be a JSON object')
    return content, value


def exists(path):
    return os.path.lexists(path)


def checker_identity(expected_hash):
    require(re.fullmatch(r'[0-9a-f]{64}', expected_hash) is not None,
            'A reviewed checker SHA-256 is required')
    # /data is Android system-owned; the protected root-owned subtree begins at adb.
    for parent in (Path('/data/adb'), CHECKER.parent.parent, CHECKER.parent):
        directory(parent, 0)
        require(not parent.lstat().st_mode & 0o022, 'Checker parent is writable by another UID')
    value = regular_bytes(CHECKER, 0, limit=4 * 1024 * 1024)
    require(stat.S_IMODE(CHECKER.lstat().st_mode) == 0o700, 'Checker must be root-only executable')
    require(hashlib.sha256(value).hexdigest() == expected_hash, 'Checker identity mismatch')


def inspect(args):
    require(os.getuid() == 0, 'Authorized Android root is required')
    termux_uid, google_uid, aicore_uid = [package_uid(name) for name in PACKAGES]
    host = Path(args.host_config); google = Path(args.google_files); aicore = Path(args.aicore_files)
    helper = Path(args.helper_state)
    host_parent = directory(host.parent, termux_uid, private=True)
    app_parent = directory(google, google_uid); old_parent = directory(aicore, aicore_uid)
    directory(helper, termux_uid, private=True)
    for app, uid, package in ((google, google_uid, PACKAGES[1]), (aicore, aicore_uid, PACKAGES[2])):
        directory(app.parent, uid)
        require(app.name == 'files' and app.parent.name == package, 'Expected installed application files directory')
        require(re.fullmatch(r'u:object_r:privapp_data_file:s0(?::c[0-9]+(?:,c[0-9]+)*)?', label(app)) is not None,
                'Application data SELinux context is invalid')
        require(label(app.parent) == label(app), 'Application parent context mismatch')
    checker_identity(args.checker_sha256)
    host_bytes, config = read_json(host, termux_uid)
    require(label(host) == label(host.parent), 'Host configuration context mismatch')
    require(isinstance(config.get('token'), str) and len(config['token']) >= 64,
            'Existing execution credential is invalid')
    require(type(config.get('port')) is int and 1 <= config['port'] <= 65535, 'Host port is invalid')
    certificate = Path(config.get('certificate', ''))
    require(certificate.is_absolute(), 'Existing TLS certificate path must be absolute')
    certificate_bytes = regular_bytes(certificate, termux_uid, private=False)
    try:
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(certificate_bytes.decode('ascii'))).hexdigest()
    except (ValueError, UnicodeError) as error:
        raise ConfigurationError('Existing TLS certificate is invalid') from error
    app = google / CLIENT_NAME; old = aicore / CLIENT_NAME
    app_bytes, client = read_json(app, google_uid) if exists(app) else (None, None)
    old_bytes, retired = read_json(old, aicore_uid) if exists(old) else (None, None)
    if client is not None: require(label(app) == label(google), 'Google credential context mismatch')
    if retired is not None: require(label(old) == label(aicore), 'AICore credential context mismatch')
    current = config.get('nano_residency')
    if current is None:
        require(client is None and retired is None, 'Partial residency configuration requires manual recovery')
        state = 'needs_apply'
    else:
        require(isinstance(current, dict) and set(current) == {'token', 'helper_state', 'expected_uid'},
                'Existing broker configuration is invalid')
        require(isinstance(current['token'], str) and re.fullmatch(r'[0-9a-f]{64}', current['token']) is not None
                and current['token'] != config['token'], 'Residency credential is not separate')
        require(current['helper_state'] == str(helper) and type(current['expected_uid']) is int
                and current['expected_uid'] == aicore_uid, 'Existing broker owner/state differs')
        wanted = dict(port=config['port'], certificate_sha256=pin, token=current['token'])
        if retired is not None:
            require(retired == wanted and client is None, 'Ambiguous credential migration requires manual recovery')
            state = 'needs_aicore_migration'
        else:
            require(client == wanted, 'Partial or mismatched Google credential requires manual recovery')
            state = 'ready'
    return dict(state=state, host=host, app=app, old=old, config=config, pin=pin,
                host_bytes=host_bytes, app_bytes=app_bytes, old_bytes=old_bytes,
                host_uid=termux_uid, app_uid=google_uid, aicore_uid=aicore_uid,
                helper=str(helper), host_label=label(host), app_label=label(google),
                old_label=label(aicore),
                host_parent_identity=(host_parent.st_dev, host_parent.st_ino),
                app_parent_identity=(app_parent.st_dev, app_parent.st_ino),
                old_parent_identity=(old_parent.st_dev, old_parent.st_ino))


@contextmanager
def pinned_directory(path, uid, identity, private=False, context=None):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and info.st_gid == uid
                and (info.st_dev, info.st_ino) == identity
                and not info.st_mode & (0o077 if private else 0o002),
                'Directory changed before provisioning')
        if context is not None:
            require(label(descriptor) == context, 'Directory context changed before provisioning')
        yield descriptor
    finally:
        os.close(descriptor)


def atomic(parent, name, content, uid, context):
    """All mutation stays relative to an already authenticated directory FD."""
    require(name not in ('', '.', '..') and '/' not in name, 'Invalid configuration filename')
    temporary = '.nano-residency-' + secrets.token_hex(16)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=parent)
    try:
        os.fchmod(descriptor, 0o600)
        set_label(descriptor, context)
        with os.fdopen(descriptor, 'wb', closefd=False) as stream:
            stream.write(content); stream.flush()
        os.fchown(descriptor, uid, uid)
        os.fsync(descriptor)
        os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    finally:
        os.close(descriptor)
        try: os.unlink(temporary, dir_fd=parent)
        except FileNotFoundError: pass


def apply(args, plan, progress=None):
    progress = {} if progress is None else progress
    if plan['state'] == 'ready': return False
    require(plan['state'] != 'needs_aicore_migration' or args.migrate_aicore,
            'Use --migrate-aicore to rotate and retire the obsolete credential')
    require(args.backup_dir is not None, '--backup-dir is required for changes')
    backup = Path(args.backup_dir)
    backup_parent = directory(backup.parent, 0, private=True)
    require(not exists(backup), 'Backup directory must be new')
    # Revalidate every input before writing; check mode has never created state or secrets.
    fresh = inspect(args)
    require(all(fresh[key] == plan[key] for key in ('state', 'host_bytes', 'app_bytes', 'old_bytes',
                'host_parent_identity', 'app_parent_identity', 'old_parent_identity')),
            'Configuration changed during preparation')
    with ExitStack() as stack:
        # Pin every destination before the first write. Renaming an app-owned
        # directory afterward cannot redirect writes into another filesystem tree.
        parents = {}
        for key, path, uid, private, context in (
                ('host', plan['host'].parent, plan['host_uid'], True, plan['host_label']),
                ('app', plan['app'].parent, plan['app_uid'], False, plan['app_label']),
                ('old', plan['old'].parent, plan['aicore_uid'], False, plan['old_label'])):
            parents[key] = stack.enter_context(pinned_directory(path, uid,
                plan[key + '_parent_identity'], private=private, context=context))
        backup_parent_fd = stack.enter_context(pinned_directory(backup.parent, 0,
            (backup_parent.st_dev, backup_parent.st_ino), private=True))
        progress['writes_started'] = True
        os.mkdir(backup.name, 0o700, dir_fd=backup_parent_fd)
        backup_fd = os.open(backup.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=backup_parent_fd)
        try:
            for key, name in (('host_bytes', 'host.json.before'), ('app_bytes', 'google.json.before'),
                              ('old_bytes', 'aicore.json.retired')):
                if plan[key] is not None:
                    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=backup_fd)
                    with os.fdopen(fd, 'wb') as stream:
                        stream.write(plan[key]); stream.flush(); os.fsync(stream.fileno())
            os.fsync(backup_fd)
            os.fsync(backup_parent_fd)
        finally:
            os.close(backup_fd)
        token = secrets.token_hex(32)
        require(token != plan['config']['token'] and token != plan['config'].get('nano_residency', {}).get('token'),
                'Credential generation collision')
        config = dict(plan['config'], nano_residency=dict(token=token, helper_state=plan['helper'],
                                                        expected_uid=plan['aicore_uid']))
        client = dict(port=config['port'], certificate_sha256=plan['pin'], token=token)
        encode = lambda value: (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()
        # Atomic per file; no process reload. Interrupted multi-file provisioning
        # is reported as incomplete and needs inspection using the private backup.
        atomic(parents['app'], plan['app'].name, encode(client), plan['app_uid'], plan['app_label'])
        atomic(parents['host'], plan['host'].name, encode(config), plan['host_uid'], plan['host_label'])
        if plan['old_bytes'] is not None:
            require(regular_bytes(plan['old'].name, plan['aicore_uid'], dir_fd=parents['old'])
                    == plan['old_bytes'], 'Retired credential changed')
            os.unlink(plan['old'].name, dir_fd=parents['old'])
            os.fsync(parents['old'])
    require(inspect(args)['state'] == 'ready', 'Post-write verification failed; retain private backup')
    return True


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('host-config', 'google-files', 'aicore-files', 'helper-state', 'checker-sha256'):
        parser.add_argument('--' + name, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check', action='store_true', help='Read-only preflight (the default)')
    mode.add_argument('--apply', action='store_true', help='Provision only; never reload a process')
    parser.add_argument('--backup-dir')
    parser.add_argument('--migrate-aicore', action='store_true', help='Rotate and retire obsolete AICore credential')
    args = parser.parse_args(argv)
    progress = {}
    try:
        plan = inspect(args)
        changed = apply(args, plan, progress) if args.apply else False
        print(json.dumps(dict(state='ready' if changed else plan['state'], changed=changed,
                              reload_required=changed, secret_values_omitted=True)))
        return 0
    except (ConfigurationError, OSError, subprocess.SubprocessError, ValueError, TypeError):
        # Exceptions may contain paths or input fragments; never echo configuration data.
        incomplete = progress.get('writes_started', False)
        print(json.dumps(dict(state='apply_incomplete' if incomplete else 'rejected',
                              changed=None if incomplete else False,
                              changes_may_have_occurred=incomplete,
                              error='Configuration preflight or apply failed; inspect private inputs and backups')))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
