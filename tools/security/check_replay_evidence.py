#!/usr/bin/env python3
"""Verify the reviewed local browser walkthrough and its source commit."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys

from artifacts import HEX256, SHA, image_info, require, secret_scan, timestamp, unique_fields

IMAGES = {'dependency-outage.png', 'verified-recovery.png'}
VIDEO = 'checkout-walkthrough.webm'
STATUSES = [503, 503, 201, 504, 200]
STEPS = ['capture-start', 'dependency-failure-1', 'dependency-failure-2',
         'dependency-recovered', 'response-lost', 'idempotent-retry']
CHECKS = {'equalCorrelation', 'actualReplayDomRecords', 'inputCanaryAbsent',
          'sentryCanaryAbsent', 'noExternalRequests', 'noReplayUpload',
          'noDuplicateOrder'}


def validate(directory):
    require(directory.is_dir() and not any(part.is_symlink() for part in [directory, *directory.parents]),
            'Evidence directory must be local and contain no symlinks')
    file_names = IMAGES | {VIDEO}
    require({path.name for path in directory.iterdir()} == file_names | {'summary.json'},
            'Unexpected replay evidence filename')
    require(all(path.is_file() and not path.is_symlink() for path in directory.iterdir()),
            'Replay evidence must contain regular files')

    manifest = directory / 'summary.json'
    require(manifest.stat().st_size <= 16_000, 'Replay manifest too large')
    report = json.loads(manifest.read_text(), object_pairs_hook=unique_fields)
    require(set(report) == {'sourceRevision', 'recordedAt', 'scope', 'steps', 'checkoutStatuses',
                            'committedOrders', 'replayMarkers', 'replayNetworkStatuses', 'sentryEvents',
                            'distinctFingerprints', 'checks', 'files'}, 'Unexpected manifest fields')
    require(report['scope'] == 'real browser SDKs on loopback; in-memory OpenReplay capture and Sentry envelope verification',
            'Unexpected rehearsal scope')
    timestamp(report['recordedAt'])
    require(isinstance(report['sourceRevision'], str) and SHA.fullmatch(report['sourceRevision']),
            'Invalid source commit')
    subprocess.run(['git', 'merge-base', '--is-ancestor', report['sourceRevision'], 'HEAD'],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    require(report['steps'] == STEPS, 'Rehearsal steps do not match')
    for key in ('checkoutStatuses', 'replayNetworkStatuses'):
        require(report[key] == STATUSES and all(type(value) is int for value in report[key]),
                'HTTP outcomes do not match')
    for key, count in {'committedOrders': 2, 'replayMarkers': 6, 'sentryEvents': 3, 'distinctFingerprints': 2}.items():
        require(type(report[key]) is int and report[key] == count, 'Unexpected evidence count')
    require(isinstance(report['checks'], dict) and set(report['checks']) == CHECKS
            and all(value is True for value in report['checks'].values()), 'Required checks did not pass')

    require(isinstance(report['files'], dict) and set(report['files']) == file_names,
            'Invalid media manifest')
    for name in sorted(file_names):
        path = directory / name
        entry = report['files'][name]
        require(set(entry) == {'bytes', 'sha256'} and type(entry['bytes']) is int
                and 1024 < entry['bytes'] < 8 * 1024 * 1024 and entry['bytes'] == path.stat().st_size
                and isinstance(entry['sha256'], str) and HEX256.fullmatch(entry['sha256']),
                'Invalid media manifest fields')
        if name in IMAGES:
            details = image_info(path)
            require((details['width'], details['height']) == (1280, 720), 'Unexpected PNG size')
            digest = details['sha256']
        else:
            data = path.read_bytes()
            require(data.startswith(bytes.fromhex('1a45dfa3')) and b'webm' in data[:64],
                    'Invalid WebM header')
            digest = hashlib.sha256(data).hexdigest()
        require(digest == entry['sha256'], 'Media digest mismatch')
    secret_scan(directory)


if __name__ == '__main__':
    try:
        validate(Path(sys.argv[1]).absolute())
    except (OSError, ValueError, TypeError, IndexError, subprocess.SubprocessError):
        print('Replay evidence rejected (details withheld).', file=sys.stderr)
        sys.exit(1)
    print('Replay manifest, source ancestry, media integrity and secret scan passed.')
