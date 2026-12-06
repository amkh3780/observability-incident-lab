#!/usr/bin/env python3
"""Revalidate exactly one allowlisted successful profile artifact directory."""
import argparse
import sys
from artifacts import check_bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', required=True, choices=['elk', 'sentry'])
    parser.add_argument('--directory', required=True)
    args = parser.parse_args()
    try:
        check_bundle(args.profile, args.directory)
    except Exception:
        print('Evidence publication rejected (details and private data withheld).', file=sys.stderr)
        return 1
    print('Closed report, exact screenshot allowlist, PNG integrity, hashes and secret scan passed.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
