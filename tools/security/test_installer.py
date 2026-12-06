"""Fail-closed checksum and archive-member regressions; no network needed."""
import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location('pinned_installer', Path(__file__).parents[1] / 'install.py')
installer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(installer)


class PinnedInstall(unittest.TestCase):
    def test_bad_checksum_never_installs_a_binary(self):
        with tempfile.TemporaryDirectory() as directory:
            output, cache = Path(directory) / 'bin', Path(directory) / 'downloads'
            output.mkdir(); cache.mkdir()
            spec = {'url': 'https://github.com/example/releases/download/v1/tool',
                    'sha256': '0' * 64, 'format': 'binary', 'version': 'v1'}
            class Response(io.BytesIO):
                def geturl(self):
                    return spec['url']
            with patch.object(installer, 'urlopen', return_value=Response(b'synthetic corrupt download')):
                with self.assertRaises(ValueError):
                    installer.install('tool', spec, output, cache)
            self.assertFalse((output / 'tool').exists())
            self.assertEqual(list(cache.iterdir()), [])

    def test_tarball_cannot_install_a_symlink_member(self):
        with tempfile.TemporaryDirectory() as directory:
            output, cache = Path(directory) / 'bin', Path(directory) / 'downloads'
            output.mkdir(); cache.mkdir()
            data = io.BytesIO()
            with tarfile.open(fileobj=data, mode='w:gz') as archive:
                member = tarfile.TarInfo('tool')
                member.type = tarfile.SYMTYPE
                member.linkname = '/synthetic-private-target'
                archive.addfile(member)
            checksum = hashlib.sha256(data.getvalue()).hexdigest()
            (cache / ('tool-' + checksum)).write_bytes(data.getvalue())
            spec = {'url': 'https://github.com/example/releases/download/v1/tool.tar.gz',
                    'sha256': checksum, 'format': 'tar.gz', 'member': 'tool', 'version': 'v1'}
            with self.assertRaises(ValueError):
                installer.install('tool', spec, output, cache)
            self.assertEqual(list(output.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
