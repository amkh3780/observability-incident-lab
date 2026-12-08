#!/usr/bin/env python3
"""Verify the reviewed local browser walkthrough and its source commit."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from artifacts import HEX256, SHA, image_info, require, secret_scan, timestamp, unique_fields

IMAGES = {'dependency-outage.png', 'verified-recovery.png'}
VIDEO = 'checkout-walkthrough.webm'
NATIVE_IMAGES = {'openreplay-native-player.png', 'openreplay-native-network.png',
                 'openreplay-native-performance.png'}
NATIVE_VIDEO = 'openreplay-native-walkthrough.webm'
NATIVE_CHECKS = {'nativeRecordedDOMVisible', 'nativeRecoveryAndIdempotentRetryVisible',
                 'syntheticCanaryAbsentFromVisibleTextAndInputValues'}
STATUSES = [503, 503, 201, 504, 200]
STEPS = ['capture-start', 'dependency-failure-1', 'dependency-failure-2',
         'dependency-recovered', 'response-lost', 'idempotent-retry']
CHECKS = {'equalCorrelation', 'actualReplayDomRecords', 'inputCanaryAbsent',
          'sentryCanaryAbsent', 'noExternalRequests', 'noReplayUpload',
          'noDuplicateOrder'}


def read_manifest(directory, file_names):
    require(directory.is_dir() and not any(part.is_symlink() for part in [directory, *directory.parents]),
            'Evidence directory must be local and contain no symlinks')
    require({path.name for path in directory.iterdir()} == file_names | {'summary.json'},
            'Unexpected replay evidence filename')
    require(all(path.is_file() and not path.is_symlink() for path in directory.iterdir()),
            'Replay evidence must contain regular files')

    manifest = directory / 'summary.json'
    require(manifest.stat().st_size <= 16_000, 'Replay manifest too large')
    return json.loads(manifest.read_text(), object_pairs_hook=unique_fields)


def verify_source(revision):
    require(isinstance(revision, str) and SHA.fullmatch(revision), 'Invalid source commit')
    subprocess.run(['git', 'merge-base', '--is-ancestor', revision, 'HEAD'],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)


def validate(directory):
    report = read_manifest(directory, IMAGES | {VIDEO})
    require(set(report) == {'sourceRevision', 'recordedAt', 'scope', 'steps', 'checkoutStatuses',
                            'committedOrders', 'replayMarkers', 'replayNetworkStatuses', 'sentryEvents',
                            'distinctFingerprints', 'checks', 'files'}, 'Unexpected manifest fields')
    require(report['scope'] == 'real browser SDKs on loopback; in-memory OpenReplay capture and Sentry envelope verification',
            'Unexpected rehearsal scope')
    timestamp(report['recordedAt'])
    verify_source(report['sourceRevision'])
    require(report['steps'] == STEPS, 'Rehearsal steps do not match')
    for key in ('checkoutStatuses', 'replayNetworkStatuses'):
        require(report[key] == STATUSES and all(type(value) is int for value in report[key]),
                'HTTP outcomes do not match')
    for key, count in {'committedOrders': 2, 'replayMarkers': 6, 'sentryEvents': 3, 'distinctFingerprints': 2}.items():
        require(type(report[key]) is int and report[key] == count, 'Unexpected evidence count')
    require(isinstance(report['checks'], dict) and set(report['checks']) == CHECKS
            and all(value is True for value in report['checks'].values()), 'Required checks did not pass')
    verify_media(directory, report['files'], IMAGES, VIDEO, (1280, 720))


def validate_native(directory):
    report = read_manifest(directory, NATIVE_IMAGES | {NATIVE_VIDEO})
    require(set(report) == NATIVE_CHECKS | {'scenario', 'recordedAt', 'checkoutStatuses',
            'committedOrders', 'panelsOpened', 'openReplayVersion', 'openReplayChartCommit',
            'fixtureSourceRevision', 'nativeHarnessSha256', 'videoTrimmedLeadingSeconds', 'files'},
            'Unexpected native replay manifest fields')
    timestamp(report['recordedAt'])
    verify_source(report['fixtureSourceRevision'])
    require(report['scenario'] == 'synthetic native OpenReplay checkout'
            and report['openReplayVersion'] == '1.28.0'
            and report['openReplayChartCommit'] == '7b09a9b02e27365d854cfced101ad59e8bd123de'
            and isinstance(report['nativeHarnessSha256'], str) and HEX256.fullmatch(report['nativeHarnessSha256']),
            'Unexpected native replay provenance')
    require(report['checkoutStatuses'] == STATUSES
            and all(type(value) is int for value in report['checkoutStatuses'])
            and type(report['committedOrders']) is int and report['committedOrders'] == 2,
            'Unexpected native checkout outcomes')
    require(all(report[key] is True for key in NATIVE_CHECKS)
            and isinstance(report['panelsOpened'], dict) and set(report['panelsOpened']) == {'network', 'performance'}
            and all(value is True for value in report['panelsOpened'].values())
            and type(report['videoTrimmedLeadingSeconds']) is int and report['videoTrimmedLeadingSeconds'] == 19,
            'Native replay checks did not pass')
    verify_media(directory, report['files'], NATIVE_IMAGES, NATIVE_VIDEO, (1440, 900))


def verify_media(directory, files, images, video, dimensions):
    file_names = images | {video}
    require(isinstance(files, dict) and set(files) == file_names, 'Invalid media manifest')
    for name in sorted(file_names):
        path = directory / name
        entry = files[name]
        require(set(entry) == {'bytes', 'sha256'} and type(entry['bytes']) is int
                and 1024 < entry['bytes'] < 8 * 1024 * 1024 and entry['bytes'] == path.stat().st_size
                and isinstance(entry['sha256'], str) and HEX256.fullmatch(entry['sha256']),
                'Invalid media manifest fields')
        if name in images:
            details = image_info(path)
            require((details['width'], details['height']) == dimensions, 'Unexpected PNG size')
            digest = details['sha256']
        else:
            data = path.read_bytes()
            require(data.startswith(bytes.fromhex('1a45dfa3')) and b'webm' in data[:64],
                    'Invalid WebM header')
            digest = hashlib.sha256(data).hexdigest()
        require(digest == entry['sha256'], 'Media digest mismatch')
    secret_scan(directory)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--native', action='store_true')
    args = parser.parse_args()
    try:
        validator = validate_native if args.native else validate
        validator(args.directory.absolute())
    except (OSError, ValueError, TypeError, KeyError, IndexError, subprocess.SubprocessError):
        print('Replay evidence rejected (details withheld).', file=sys.stderr)
        sys.exit(1)
    print('Replay manifest, source ancestry, media integrity and secret scan passed.')
