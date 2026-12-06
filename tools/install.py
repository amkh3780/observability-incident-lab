#!/usr/bin/env python3
"""Install selected checksum-pinned Linux amd64 tools into ignored build/bin.

Usage: python3 tools/install.py gitleaks
No sudo, global PATH edits, shell pipelines or archive extraction are used.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sys
import tarfile
import tempfile
from urllib.parse import urlparse
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
MAX_BYTES = 192 * 1024 * 1024
ALLOWED_HOSTS = {'github.com'}


def checked_spec(name, spec):
    url = urlparse(spec['url'])
    if (url.scheme != 'https' or url.hostname not in ALLOWED_HOSTS
            or url.username or url.password or url.query or url.fragment):
        raise ValueError('Tool download URL must be an approved credential-free HTTPS origin')
    checksum(spec)
    if spec['format'] not in {'binary', 'tar.gz'}:
        raise ValueError('Unsupported tool package format')
    if spec['format'] == 'tar.gz' and not spec.get('member'):
        raise ValueError('Tarball requires one explicit binary member')
    if not re.fullmatch(r'[a-z][a-z0-9-]*', name):
        raise ValueError('Invalid tool name')
    return spec


def checksum(spec):
    algorithms = [key for key in ('sha256', 'sha512') if key in spec]
    if len(algorithms) != 1:
        raise ValueError('Each tool requires exactly one checksum pin')
    algorithm = algorithms[0]
    length = 64 if algorithm == 'sha256' else 128
    if not re.fullmatch(r'[0-9a-f]{' + str(length) + '}', spec[algorithm]):
        raise ValueError('Tool checksum pin must have its exact algorithm length')
    return algorithm, spec[algorithm]


def digest(path, algorithm='sha256'):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, algorithm).hexdigest()


def safe_directory(path):
    # Refuse symlink components below this repository, including existing build.
    for parent in [path, *path.parents]:
        if parent == ROOT:
            break
        if parent.is_symlink():
            raise ValueError('Refuse an installer output directory containing symlinks')
    path.mkdir(parents=True, exist_ok=True, mode=0o700)


def download(spec, destination):
    algorithm, expected = checksum(spec)
    if destination.is_symlink():
        raise ValueError('Refuse a symlinked download cache')
    if destination.is_file() and digest(destination, algorithm) == expected:
        return
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as target:
            temp = Path(target.name)
            with urlopen(spec['url'], timeout=45) as source:
                # Redirects must remain HTTPS; GitHub release assets use their
                # official signed release-assets CDN redirect.
                if urlparse(source.geturl()).scheme != 'https':
                    raise ValueError('Refuse a non-HTTPS download redirect')
                total = 0
                while block := source.read(1024 * 1024):
                    total += len(block)
                    if total > MAX_BYTES:
                        raise ValueError('Tool archive exceeds the download size bound')
                    target.write(block)
        if digest(temp, algorithm) != expected:
            raise ValueError('Downloaded tool checksum does not match the reviewed pin')
        os.replace(temp, destination)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def install(name, spec, output, cache):
    checked_spec(name, spec)
    algorithm, expected = checksum(spec)
    archive = cache / (name + '-' + expected)
    download(spec, archive)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=output, delete=False) as target:
            temporary = Path(target.name)
            if spec['format'] == 'binary':
                with archive.open('rb') as source:
                    shutil.copyfileobj(source, target)
            else:
                with tarfile.open(archive, 'r:gz') as package:
                    member = package.getmember(spec['member'])
                    if not member.isfile() or not 0 < member.size <= MAX_BYTES:
                        raise ValueError('The pinned binary archive member is not a bounded regular file')
                    with package.extractfile(member) as source:
                        shutil.copyfileobj(source, target)
        temporary.chmod(0o755)
        destination = output / name
        if destination.is_symlink():
            raise ValueError('Refuse a symlinked tool destination')
        os.replace(temporary, destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    print(f'Installed {name} {spec["version"]} with verified {algorithm.upper()} into build/bin.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    lock = json.loads((ROOT / 'tools/security/toolchain.lock.json').read_text())
    parser.add_argument('tools', nargs='+', choices=sorted(lock['tools']))
    args = parser.parse_args()
    if platform.system() != 'Linux' or platform.machine() not in {'x86_64', 'amd64'}:
        parser.error('This reviewed lock currently supports Linux amd64 only')
    output, cache = ROOT / 'build/bin', ROOT / 'build/downloads'
    try:
        safe_directory(output); safe_directory(cache)
        for name in dict.fromkeys(args.tools):
            install(name, lock['tools'][name], output, cache)
    except (OSError, ValueError, KeyError, tarfile.TarError):
        print('Pinned tool installation failed; no unverified tool was installed.', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
