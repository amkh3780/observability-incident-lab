#!/usr/bin/env python3
"""Reject private publication paths, including files deleted later in a PR.

Adapted from the author's devops-platform-lab security gates, originally derived
from Ticketing-DevOps-Lab. There is deliberately no .env.example exception.
Only counts are printed: neither file contents nor sensitive filenames are logged.
"""
import argparse
from pathlib import PurePosixPath
import re
import subprocess
import sys


PRIVATE_DIRS = {
    '.aws', '.ssh', '.kube', '.docker', '.gnupg', '.terraform', '.runtime',
    'runtime-private', 'runtime', 'build', 'dist', 'node_modules', '.cache',
    'dump', 'dumps', 'backups', '__pycache__', 'raw-logs', 'browser-storage',
}
PRIVATE_NAMES = {
    'credentials', 'id_rsa', 'id_ed25519', 'id_ecdsa', '.npmrc', '.netrc',
    '.pypirc', '.git-credentials', 'storage-state.json', 'browser-storage.json',
}
PRIVATE_SUFFIXES = {
    '.pem', '.key', '.p12', '.pfx', '.bson', '.dump', '.archive', '.log',
    '.tfstate', '.pyc', '.har', '.jsonl', '.ndjson', '.sqlite', '.sqlite3', '.db',
    '.zip', '.tgz', '.gz', '.tar',
}


def forbidden(name):
    path = PurePosixPath(name.lower())
    return (
        any(part in PRIVATE_DIRS for part in path.parts)
        or any(part == '.env' or part.startswith('.env.') or part.endswith('.env')
               or '.env.' in part for part in path.parts)
        or any('kubeconfig' in part for part in path.parts)
        or path.name in PRIVATE_NAMES
        or path.suffix in PRIVATE_SUFFIXES
        or path.name.endswith('.tfstate.backup')
        or path.name.startswith('cookies') and path.suffix == '.txt'
    )


def git(*args):
    return subprocess.check_output(['git', *args], stderr=subprocess.DEVNULL)


def validate_base(base):
    if not re.fullmatch(r'[0-9a-fA-F]{40}', base):
        raise ValueError('Base must be a full Git commit SHA')
    git('cat-file', '-e', base + '^{commit}')
    return base


def paths(staged=False, base=None):
    if staged:
        raw = git('diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z')
    else:
        raw = git('ls-files', '--cached', '--others', '--exclude-standard', '-z')
    names = raw.decode('utf-8', 'surrogateescape').split('\0')
    if base:
        validate_base(base)
    commits = git('rev-list', base + '..HEAD') if base else git('rev-list', '--all')
    for commit in commits.decode().splitlines():
        names.extend(git('diff-tree', '--root', '-m', '--no-commit-id',
                         '--name-only', '--diff-filter=ACMR', '-r', '-z', commit)
                     .decode('utf-8', 'surrogateescape').split('\0'))
    return set(filter(None, names))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--staged', action='store_true')
    history = parser.add_mutually_exclusive_group()
    history.add_argument('--base')
    history.add_argument('--full-history', action='store_true', help='Explicitly scan all reachable history (the default)')
    args = parser.parse_args()
    try:
        count = sum(forbidden(name) for name in paths(args.staged, args.base))
    except (ValueError, subprocess.CalledProcessError):
        print('Path policy could not verify the requested Git history.', file=sys.stderr)
        return 2
    if count:
        print(f'Publication blocked: {count} private paths (names and contents withheld).', file=sys.stderr)
        return 1
    print('Publication path policy passed, including requested introduced history.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
