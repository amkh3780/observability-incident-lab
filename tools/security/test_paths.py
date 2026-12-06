"""Publication gate regressions, including a secret path removed before PR head."""
import pathlib
import subprocess
import sys
import tempfile
import unittest

from check_paths import forbidden


class PublicationPaths(unittest.TestCase):
    def test_private_paths_have_no_template_exception(self):
        for name in ['.env', '.env.example', 'auth/.ENV.production', 'prod.env',
                     '.aws/credentials', 'build/output.json', 'x/kubeconfig-ci.yaml',
                     'x/runtime/report.json', 'evidence/key.pem', 'data.dump',
                     'cookies.txt', '.git-credentials', 'state/terraform.tfstate.backup']:
            with self.subTest(name=name):
                self.assertTrue(forbidden(name))

    def test_safe_paths(self):
        for name in ['tools/install.py', 'versions.lock.json', 'docs/evidence/summary.json',
                     'docs/evidence/images/gitops.png', 'bootstrap/render.py']:
            with self.subTest(name=name):
                self.assertFalse(forbidden(name))

    def test_added_then_deleted_path_is_still_rejected(self):
        checker = pathlib.Path(__file__).with_name('check_paths.py').resolve()
        with tempfile.TemporaryDirectory() as directory:
            repo = pathlib.Path(directory)
            def git(*args):
                return subprocess.check_output(['git', *args], cwd=repo,
                                               stderr=subprocess.DEVNULL, text=True).strip()
            git('init', '-q'); git('config', 'user.name', 'Policy fixture')
            git('config', 'user.email', 'fixture@example.invalid')
            (repo / 'README.md').write_text('Synthetic baseline\n')
            git('add', '.'); git('commit', '-qm', 'baseline')
            base = git('rev-parse', 'HEAD')
            (repo / '.env.example').write_text('PRIVATE_CANARY=do-not-print-fixture\n')
            git('add', '.env.example'); git('commit', '-qm', 'introduce forbidden path')
            git('rm', '-q', '.env.example'); git('commit', '-qm', 'remove forbidden path')
            current = subprocess.run([sys.executable, str(checker)], cwd=repo, capture_output=True)
            history = subprocess.run([sys.executable, str(checker), '--base', base], cwd=repo, capture_output=True)
            self.assertEqual(current.returncode, 1)  # No base means all history.
            self.assertEqual(history.returncode, 1)
            self.assertNotIn(b'do-not-print-fixture', history.stdout + history.stderr)
            self.assertNotIn(b'.env.example', history.stdout + history.stderr)

    def test_untracked_private_path_is_rejected(self):
        checker = pathlib.Path(__file__).with_name('check_paths.py').resolve()
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(['git', 'init', '-q', directory], check=True)
            (pathlib.Path(directory) / '.env.example').write_text('NOT_A_CREDENTIAL=fixture\n')
            result = subprocess.run([sys.executable, str(checker)], cwd=directory, capture_output=True)
            self.assertEqual(result.returncode, 1)


if __name__ == '__main__':
    unittest.main()
