#!/usr/bin/env python3
"""Run pinned Gitleaks on the complete publishable tree and Git history.

No findings or scanner output are printed or uploaded. This is a gate, not a
guarantee that arbitrary images or application data are safe to publish.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from check_paths import git, validate_base

ROOT = Path(__file__).resolve().parents[2]


def scan(command, cwd):
    # Clear ambient Gitleaks configuration/baseline overrides. No allowlists or
    # ignore files are accepted from the repository being scanned.
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith('GITLEAKS_')}
    result = subprocess.run(command, cwd=cwd, env=environment,
                            capture_output=True, timeout=180)
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        print('Secret scan rejected publishable content (findings withheld).', file=sys.stderr)
    else:
        print('Secret scan failed to complete (scanner output withheld).', file=sys.stderr)
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    history = parser.add_mutually_exclusive_group()
    history.add_argument('--base', help='Full SHA for introduced-commit scanning; otherwise all history')
    history.add_argument('--full-history', action='store_true', help='Explicitly scan all reachable history (the default)')
    args = parser.parse_args()
    scanner = ROOT / 'build/bin/gitleaks'
    if not scanner.is_file():
        print('Install the pinned Gitleaks binary first.', file=sys.stderr)
        return 2
    try:
        if args.base:
            validate_base(args.base)
        names = git('ls-files', '--cached', '--others', '--exclude-standard', '-z')
        with tempfile.TemporaryDirectory(prefix='incident-secret-scan-') as directory:
            snapshot = Path(directory) / 'tree'
            snapshot.mkdir(mode=0o700)
            config = Path(directory) / 'scanner.toml'
            config.write_text('[extend]\nuseDefault = true\n')
            for name in filter(None, names.decode('utf-8', 'surrogateescape').split('\0')):
                path = Path(name)
                # Git symlinks are not dereferenced into the filesystem. Reject
                # them rather than risking scanning private files outside Git.
                if (path.is_absolute() or '..' in path.parts
                        or any(part.is_symlink() for part in [path, *path.parents])):
                    print('Secret scan rejected a non-regular publication path.', file=sys.stderr)
                    return 2
                if not path.exists():
                    continue  # Tracked deletion; history scan still covers it.
                if not path.is_file():
                    print('Secret scan requires regular publication files.', file=sys.stderr)
                    return 2
                target = snapshot / path
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, target)
            common = [str(scanner), '--no-banner', '--redact', '--log-level', 'error',
                      '--config', str(config),
                      '--ignore-gitleaks-allow', '--gitleaks-ignore-path', str(Path(directory) / 'absent-ignore')]
            # Running outside the repository prevents automatic .gitleaks.toml
            # configuration discovery. A copied .gitleaks.toml is scanned as data.
            if not scan(common + ['dir', str(snapshot)], directory):
                return 1
            history = args.base + '..HEAD' if args.base else '--all --full-history'
            if not scan(common + ['git', str(Path.cwd()), '--log-opts=' + history], directory):
                return 1
        print('Secret policy passed: complete publishable tree and Git history.')
        return 0
    except (ValueError, subprocess.CalledProcessError, OSError, subprocess.TimeoutExpired):
        print('Secret policy could not complete safely (details withheld).', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
