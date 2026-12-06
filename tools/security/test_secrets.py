"""Exercise the installed scanner, including removed secrets and ignore bypasses."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CHECKER = Path(__file__).with_name('check_secrets.py').resolve()
# Intentionally constructed synthetic canary; never a usable credential.
CANARY = 'gh' + 'p_' + 'AbC9dEfGh1jKlMnP2qRsTuVw3xYz456789ab'


class SecretGate(unittest.TestCase):
    def repository(self, directory):
        repo = Path(directory)
        def git(*args):
            return subprocess.check_output(['git', *args], cwd=repo,
                                           stderr=subprocess.DEVNULL, text=True).strip()
        git('init', '-q'); git('config', 'user.name', 'Secret gate fixture')
        git('config', 'user.email', 'fixture@example.invalid')
        (repo / 'README.md').write_text('Synthetic baseline\n')
        git('add', '.'); git('commit', '-qm', 'baseline')
        return repo, git, git('rev-parse', 'HEAD')

    def invoke(self, repo, *args):
        result = subprocess.run([sys.executable, str(CHECKER), *args], cwd=repo,
                                capture_output=True, timeout=30)
        self.assertNotIn(CANARY.encode(), result.stdout + result.stderr)
        return result

    def test_clean_tree_and_history_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            repo, _, _ = self.repository(directory)
            self.assertEqual(self.invoke(repo).returncode, 0)

    def test_untracked_canary_cannot_be_ignored_inline_or_by_repo_config(self):
        with tempfile.TemporaryDirectory() as directory:
            repo, _, _ = self.repository(directory)
            (repo / 'notes.txt').write_text('github_token = "' + CANARY + '" # gitleaks:allow\n')
            (repo / '.gitleaks.toml').write_text('[allowlist]\nregexes = [".*"]\n')
            self.assertEqual(self.invoke(repo).returncode, 1)

    def test_secret_added_then_deleted_is_rejected_from_introduced_history(self):
        with tempfile.TemporaryDirectory() as directory:
            repo, git, base = self.repository(directory)
            (repo / 'notes.txt').write_text('github_token = "' + CANARY + '"\n')
            git('add', '.'); git('commit', '-qm', 'synthetic secret fixture')
            git('rm', '-q', 'notes.txt'); git('commit', '-qm', 'remove fixture')
            self.assertEqual(self.invoke(repo, '--base', base).returncode, 1)

    def test_tracked_file_below_replaced_symlink_directory_is_not_dereferenced(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as outside:
            repo, git, _ = self.repository(directory)
            (repo / 'notes').mkdir()
            (repo / 'notes/public.txt').write_text('Synthetic public content\n')
            git('add', '.'); git('commit', '-qm', 'public fixture')
            (repo / 'notes/public.txt').unlink(); (repo / 'notes').rmdir()
            (Path(outside) / 'public.txt').write_text(CANARY)
            (repo / 'notes').symlink_to(outside, target_is_directory=True)
            self.assertEqual(self.invoke(repo).returncode, 2)


if __name__ == '__main__':
    unittest.main()
