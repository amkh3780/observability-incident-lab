"""Closed-schema publication boundary shared by the independent incident profiles.

PNG structure and metadata checks cannot inspect text drawn into pixels. Profiles
must use synthetic data, verify backend redaction and review the actual UI before
publishing. No OCR or comprehensive pixel-secret detection is claimed here.
"""
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[2]
SHA = re.compile(r'[0-9a-f]{40}')
HEX256 = re.compile(r'[0-9a-f]{64}')
VERSION = re.compile(r'v?\d+\.\d+\.\d+(?:[-.][a-zA-Z0-9]+)*')
CONTRACTS = {
    'elk': {
        'screenshots': ['baseline-kibana.png', 'error-burst-kibana.png', 'recovery-kibana.png'],
        'scope': 'synthetic single-node functional lab; not production capacity or availability',
        'checks': {'tlsVerified', 'unauthenticatedRejected', 'ingestCredentialScoped',
                   'viewerWriteDenied', 'redactionVerified', 'retentionConfigured'},
        'cleanup': {'containersAbsent', 'networkAbsent', 'volumesAbsent', 'imagesAbsent',
                    'privateRuntimeRemoved', 'ownedBrowsersAbsent'},
        'fields': {'schemaVersion', 'profile', 'scope', 'sourceRevision', 'stackVersion',
                   'phases', 'checks', 'cleanup'},
    },
    'sentry': {
        'screenshots': ['sentry-issues.png', 'sentry-issue-detail.png'],
        'scope': 'synthetic self-hosted error-triage lab; not production capacity or availability',
        'checks': {'installMonitoringDisabled', 'beaconDisabled', 'loopbackOnly',
                   'syntheticEventIngested', 'privacyCanaryAbsent', 'issueSeenInUI', 'statusMutationVerified'},
        'cleanup': {'containersAbsent', 'networkAbsent', 'volumesAbsent',
                    'privateRuntimeRemoved', 'ownedBrowsersAbsent', 'ownedSwapAbsent'},
        'fields': {'schemaVersion', 'profile', 'scope', 'sourceRevision', 'upstreamVersion',
                   'upstreamCommit', 'archiveSha256', 'measuredAt', 'resources', 'checks', 'cleanup'},
    },
}


def require(condition, reason):
    if not condition:
        # Reasons are internal constants; never interpolate rejected field values.
        raise ValueError(reason)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, 'Duplicate JSON fields are forbidden')
        result[key] = value
    return result


def timestamp(value):
    require(isinstance(value, str) and len(value) <= 40, 'Invalid UTC timestamp')
    try:
        result = dt.datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise ValueError('Invalid UTC timestamp') from None
    require(result.utcoffset() == dt.timedelta(0), 'Timestamp must explicitly use UTC')
    return result


def number(value, lower=0, upper=1_000_000_000):
    require(type(value) in (int, float) and math.isfinite(value) and lower <= value <= upper,
            'Invalid bounded numeric measurement')


def validate_report(profile, report, *, expected_revision=None):
    require(profile in CONTRACTS, 'Unknown artifact profile')
    contract = CONTRACTS[profile]
    require(isinstance(report, dict) and set(report) == contract['fields'], 'Unexpected report fields')
    require(type(report['schemaVersion']) is int and report['schemaVersion'] == 1, 'Invalid schema version')
    require(report['profile'] == profile and report['scope'] == contract['scope'], 'Invalid profile scope')
    require(isinstance(report['sourceRevision'], str) and SHA.fullmatch(report['sourceRevision']), 'Invalid source revision')
    if expected_revision is not None:
        require(report['sourceRevision'] == expected_revision, 'Report revision differs from executed source')
    for field in ('checks', 'cleanup'):
        require(isinstance(report[field], dict) and set(report[field]) == contract[field]
                and all(value is True for value in report[field].values()), 'Required checks or cleanup did not pass')
    if profile == 'elk':
        require(isinstance(report['stackVersion'], str) and VERSION.fullmatch(report['stackVersion']), 'Invalid public stack version')
        phases = report['phases']
        require(isinstance(phases, list) and len(phases) == 3, 'Missing ELK phases')
        previous = None
        for item, name in zip(phases, ('baseline', 'error-burst', 'recovery')):
            require(isinstance(item, dict) and set(item) == {'phase', 'submitted', 'indexed', 'errors', 'errorRate', 'capturedAt'}, 'Unexpected phase fields')
            require(item['phase'] == name, 'Invalid phase order')
            for key in ('submitted', 'indexed', 'errors'):
                require(type(item[key]) is int, 'Event counts must be integers')
                number(item[key], 0, 1_000_000)
            require(item['submitted'] > 0 and item['indexed'] == item['submitted']
                    and item['errors'] <= item['indexed'], 'Phase counts do not establish ingestion')
            number(item['errorRate'], 0, 1)
            require(math.isclose(item['errorRate'], item['errors'] / item['indexed'], abs_tol=1e-9), 'Error fraction differs from counts')
            require((item['errors'] > 0) if name == 'error-burst' else (item['errors'] == 0), 'Phase does not establish its stated condition')
            current = timestamp(item['capturedAt'])
            require(previous is None or current >= previous, 'Capture chronology is inconsistent')
            previous = current
    else:
        require(isinstance(report['upstreamVersion'], str) and VERSION.fullmatch(report['upstreamVersion']), 'Invalid public upstream version')
        require(isinstance(report['upstreamCommit'], str) and SHA.fullmatch(report['upstreamCommit']), 'Invalid upstream revision')
        require(isinstance(report['archiveSha256'], str) and HEX256.fullmatch(report['archiveSha256']), 'Invalid public archive hash')
        timestamp(report['measuredAt'])
        require(isinstance(report['resources'], dict) and set(report['resources']) == {'cpuCount', 'memAvailableMiB', 'freeDiskGiB'}, 'Unexpected resource fields')
        number(report['resources']['cpuCount'], 1, 1024)
        number(report['resources']['memAvailableMiB'], 1, 10_000_000)
        number(report['resources']['freeDiskGiB'], 1, 10_000_000)
    # Round-trip rejects unserializable values and non-finite floats everywhere.
    return json.loads(json.dumps(report, allow_nan=False))


def image_info(path):
    require(path.is_file() and not path.is_symlink(), 'Screenshot must be a regular file')
    require(path.stat().st_size <= 4_000_000, 'Screenshot exceeds size bound')
    data = path.read_bytes()
    require(data[:8] == b'\x89PNG\r\n\x1a\n', 'Only original PNG screenshots are accepted')
    offset, kinds, compressed, width, height, channels = 8, [], bytearray(), None, None, None
    allowed = {b'IHDR', b'IDAT', b'IEND', b'sRGB', b'gAMA', b'pHYs', b'cHRM'}
    while offset < len(data):
        require(offset + 12 <= len(data), 'Truncated PNG')
        size = struct.unpack('>I', data[offset:offset+4])[0]
        kind = data[offset+4:offset+8]
        require(kind in allowed and offset + 12 + size <= len(data), 'Unsupported PNG metadata or truncated chunk')
        body = data[offset+8:offset+8+size]
        crc = struct.unpack('>I', data[offset+8+size:offset+12+size])[0]
        require(zlib.crc32(kind + body) & 0xffffffff == crc, 'PNG integrity check failed')
        if kind == b'IHDR':
            require(not kinds and size == 13, 'Invalid PNG header')
            width, height, depth, color, compression, filtering, interlace = struct.unpack('>IIBBBBB', body)
            require(600 <= width <= 2400 and 400 <= height <= 2400, 'Screenshot dimensions outside bounds')
            require(depth == 8 and color in (2, 6) and compression == filtering == interlace == 0, 'Unsupported screenshot encoding')
            channels = 3 if color == 2 else 4
        elif kind == b'IDAT':
            require(width is not None and b'IEND' not in kinds, 'Invalid PNG chunk order')
            compressed.extend(body)
        elif kind == b'IEND':
            require(size == 0 and b'IDAT' in kinds and offset + 12 == len(data), 'Invalid PNG ending')
        kinds.append(kind)
        offset += size + 12
    require(kinds and kinds[-1] == b'IEND' and kinds.count(b'IHDR') == kinds.count(b'IEND') == 1, 'Incomplete PNG')
    expected = height * (width * channels + 1)
    decoder = zlib.decompressobj()
    try:
        raw = decoder.decompress(bytes(compressed), expected + 1)
    except zlib.error:
        raise ValueError('Invalid PNG compression') from None
    require(decoder.eof and not decoder.unused_data and len(raw) == expected, 'PNG pixel stream does not match dimensions')
    require(all(value <= 4 for value in raw[::width * channels + 1]), 'Invalid PNG row filter')
    return {'file': path.name, 'sha256': hashlib.sha256(data).hexdigest(), 'width': width, 'height': height}


def secret_scan(directory):
    scanner = ROOT / 'build/bin/gitleaks'
    require(scanner.is_file(), 'Install the pinned secret scanner before publication')
    with tempfile.TemporaryDirectory(prefix='incident-artifact-scan-') as temporary:
        config = Path(temporary) / 'scanner.toml'
        config.write_text('[extend]\nuseDefault = true\n')
        environment = {key: value for key, value in os.environ.items() if not key.startswith('GITLEAKS_')}
        result = subprocess.run([str(scanner), '--no-banner', '--redact', '--log-level', 'error',
                                 '--config', str(config), '--ignore-gitleaks-allow',
                                 '--gitleaks-ignore-path', str(Path(temporary) / 'absent-ignore'),
                                 'dir', str(directory)], cwd=temporary, env=environment,
                                capture_output=True, timeout=180)
    require(result.returncode == 0, 'Artifact secret scan rejected content or could not complete (details withheld)')


def check_bundle(profile, directory):
    require(profile in CONTRACTS, 'Unknown artifact profile')
    folder = Path(directory)
    require(folder.is_dir() and not any(part.is_symlink() for part in [folder, *folder.parents]), 'Artifact directory must have no symlink components')
    expected = set(CONTRACTS[profile]['screenshots']) | {'summary.json'}
    require({path.name for path in folder.iterdir()} == expected, 'Artifact directory contains missing or unapproved files')
    require(all(path.is_file() and not path.is_symlink() for path in folder.iterdir()), 'Artifact bundle contains a non-regular file')
    summary = folder / 'summary.json'
    require(summary.stat().st_size <= 64_000, 'Report exceeds size bound')
    report = json.loads(summary.read_text(), object_pairs_hook=unique_fields)
    require(isinstance(report, dict) and set(report) == CONTRACTS[profile]['fields'] | {'screenshots'}, 'Unexpected published report fields')
    screenshots = report.pop('screenshots')
    validate_report(profile, report)
    actual = [image_info(folder / name) for name in CONTRACTS[profile]['screenshots']]
    require(screenshots == actual, 'Screenshot manifest does not match original files')
    secret_scan(folder)
    return {**report, 'screenshots': actual}


def publish_artifacts(profile, source_dir, output_dir, report):
    """Publish only approved screenshots and a verified closed report after cleanup.

    Staging screenshots must survive runtime credential cleanup; keep them in a
    separate mode-0700 directory, never in the folder removed by profile teardown.
    The output must be an absent/empty directory below this repository's build/.
    """
    require(profile in CONTRACTS, 'Unknown artifact profile')
    source, output = Path(source_dir), Path(output_dir)
    require(source.is_dir() and not any(part.is_symlink() for part in [source, *source.parents]), 'Screenshot staging directory must have no symlink components')
    require({p.name for p in source.iterdir()} == set(CONTRACTS[profile]['screenshots']), 'Unapproved staging files')
    current = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    require(not subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=normal'], cwd=ROOT), 'Publish from clean committed source only')
    report = validate_report(profile, report, expected_revision=current)
    require('..' not in output.parts, 'Publication path traversal is forbidden')
    output = output.absolute()
    require(output.is_relative_to(ROOT / 'build') and output != ROOT / 'build', 'Publication output must be below ignored build/')
    for part in [output, *output.parents]:
        if part == ROOT:
            break
        require(not part.is_symlink(), 'Publication path contains a symlink')
    require(not output.exists() or output.is_dir() and not any(output.iterdir()), 'Publication output must be absent or empty')
    output.parent.mkdir(parents=True, exist_ok=True)
    report['screenshots'] = [image_info(source / name) for name in CONTRACTS[profile]['screenshots']]
    with tempfile.TemporaryDirectory(prefix='verified-artifacts-', dir=output.parent) as temporary:
        bundle = Path(temporary)
        for name in CONTRACTS[profile]['screenshots']:
            shutil.copyfile(source / name, bundle / name)
        (bundle / 'summary.json').write_text(json.dumps(report, indent=2, allow_nan=False) + '\n')
        check_bundle(profile, bundle)
        if output.exists():
            output.rmdir()
        os.replace(bundle, output)
    return report
