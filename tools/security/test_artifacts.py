"""Closed-schema, screenshot-integrity and allowlist mutation regressions."""
import copy
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import zlib

import artifacts


def png():
    def chunk(kind, body):
        return struct.pack('>I', len(body)) + kind + body + struct.pack('>I', zlib.crc32(kind + body) & 0xffffffff)
    pixels = (b'\x00' + b'\x00\x00\x00' * 800) * 600
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', 800, 600, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(pixels)) + chunk(b'IEND', b''))


def report(profile='elk'):
    contract = artifacts.CONTRACTS[profile]
    value = {'schemaVersion': 1, 'profile': profile, 'scope': contract['scope'],
             'sourceRevision': 'a' * 40, 'checks': {key: True for key in contract['checks']},
             'cleanup': {key: True for key in contract['cleanup']}}
    if profile == 'elk':
        value.update(stackVersion='9.5.7', phases=[
            {'phase': name, 'submitted': 40, 'indexed': 40, 'errors': errors,
             'errorRate': errors / 40, 'capturedAt': '2026-12-06T12:00:00+00:00'}
            for name, errors in [('baseline', 0), ('error-burst', 20), ('recovery', 0)]])
    else:
        value.update(upstreamVersion='26.11.0', upstreamCommit='b' * 40,
                     archiveSha256='c' * 64, measuredAt='2026-12-06T12:00:00+00:00',
                     resources={'cpuCount': 4, 'memAvailableMiB': 16000, 'freeDiskGiB': 80})
    return value


class ClosedReports(unittest.TestCase):
    def test_both_profile_contracts_accept_safe_fixture_reports(self):
        for profile in artifacts.CONTRACTS:
            self.assertEqual(artifacts.validate_report(profile, report(profile)), report(profile))

    def test_unknown_fields_false_cleanup_and_nonfinite_metrics_fail_closed(self):
        cases = []
        value = report(); value['rawError'] = 'PRIVATE_CANARY'; cases.append(value)
        value = report(); value['cleanup']['privateRuntimeRemoved'] = False; cases.append(value)
        value = report(); value['phases'][0]['errorRate'] = float('nan'); cases.append(value)
        value = report(); value['phases'][1]['errorRate'] = 0; cases.append(value)
        value = report(); value['phases'][0]['capturedAt'] = '2026-12-06T12:00:00'; cases.append(value)
        for value in cases:
            with self.subTest(value=value), self.assertRaises(ValueError):
                artifacts.validate_report('elk', value)

    def test_executed_revision_must_match(self):
        with self.assertRaises(ValueError):
            artifacts.validate_report('elk', report(), expected_revision='d' * 40)


class ArtifactBundles(unittest.TestCase):
    def bundle(self, folder, profile='elk'):
        for name in artifacts.CONTRACTS[profile]['screenshots']:
            (folder / name).write_bytes(png())
        value = report(profile)
        value['screenshots'] = [artifacts.image_info(folder / name) for name in artifacts.CONTRACTS[profile]['screenshots']]
        (folder / 'summary.json').write_text(json.dumps(value))
        return value

    def test_complete_allowlisted_bundle_passes_after_secret_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            value = self.bundle(folder)
            with patch.object(artifacts, 'secret_scan') as scan:
                self.assertEqual(artifacts.check_bundle('elk', folder), value)
                scan.assert_called_once_with(folder)

    def test_real_pinned_scanner_accepts_the_closed_public_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            value = self.bundle(folder)
            self.assertEqual(artifacts.check_bundle('elk', folder), value)

    def test_raw_log_or_symlink_cannot_join_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            self.bundle(folder)
            (folder / 'runtime.log').write_text('PRIVATE_CANARY')
            with self.assertRaisesRegex(ValueError, 'unapproved'):
                artifacts.check_bundle('elk', folder)
            (folder / 'runtime.log').unlink()
            name = artifacts.CONTRACTS['elk']['screenshots'][0]
            (folder / name).unlink(); (folder / name).symlink_to('/nonexistent-private-target')
            with self.assertRaises(ValueError):
                artifacts.check_bundle('elk', folder)

    def test_changed_image_and_duplicate_json_fields_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            value = self.bundle(folder)
            summary = folder / 'summary.json'
            summary.write_text('{"scope":"PRIVATE_CANARY",' + json.dumps(value)[1:])
            with self.assertRaisesRegex(ValueError, 'Duplicate'):
                artifacts.check_bundle('elk', folder)
            summary.write_text(json.dumps(value))
            image = folder / artifacts.CONTRACTS['elk']['screenshots'][0]
            image.write_bytes(image.read_bytes() + b'PRIVATE_CANARY')
            with self.assertRaises(ValueError):
                artifacts.check_bundle('elk', folder)

    def test_embedded_text_metadata_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / 'capture.png'
            original = png()
            body = b'Comment\x00PRIVATE_CANARY'
            chunk = struct.pack('>I', len(body)) + b'tEXt' + body + struct.pack('>I', zlib.crc32(b'tEXt' + body) & 0xffffffff)
            image.write_bytes(original[:33] + chunk + original[33:])
            with self.assertRaisesRegex(ValueError, 'metadata'):
                artifacts.image_info(image)

    def test_secret_scanner_failure_rejects_bundle(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            self.bundle(folder)
            with patch.object(artifacts, 'secret_scan', side_effect=ValueError('Rejected')):
                with self.assertRaises(ValueError):
                    artifacts.check_bundle('elk', folder)

    def test_output_traversal_does_not_create_files_outside_build(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'staging'; source.mkdir()
            for name in artifacts.CONTRACTS['elk']['screenshots']:
                (source / name).write_bytes(png())
            with patch.object(artifacts, 'ROOT', root), patch.object(artifacts.subprocess, 'check_output', side_effect=['a' * 40, b'']):
                with self.assertRaisesRegex(ValueError, 'traversal'):
                    artifacts.publish_artifacts('elk', source, root / 'build/../docs/evidence', report())
            self.assertFalse((root / 'docs').exists())

    def test_staging_ancestor_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            actual = root / 'actual'; actual.mkdir()
            staging = actual / 'staging'; staging.mkdir()
            (root / 'alias').symlink_to(actual, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'symlink'):
                artifacts.publish_artifacts('elk', root / 'alias/staging', root / 'build/output', report())


if __name__ == '__main__':
    unittest.main()
