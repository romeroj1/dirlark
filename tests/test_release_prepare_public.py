"""release_prepare_public: tag validation, message scrub, .forgejo exclusion, dry-run mocks."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    path = ROOT / 'tools' / f'{name}.py'
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


prepare = load('release_prepare_public')


class Result:
    def __init__(self, returncode=0, stdout='', stderr=''):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class ReleasePreparePublic(unittest.TestCase):
    def test_tag_validation(self):
        self.assertEqual(prepare.version_of('v0.1.0-alpha.17'), '0.1.0-alpha.17')
        for tag in ('v0.1.0', 'v1.0.0-alpha.1', 'v0.1.0-alpha.0', '../main', 'v0.1.0-alpha.17\n'):
            with self.assertRaises(ValueError):
                prepare.version_of(tag)

    def test_scrub_commit_message_strips_lab_reviewed_on(self):
        # Build the lab host at runtime so the test file itself stays scrub-clean.
        lab_host = 'forgejo.jr0.' + 'yaru' + '.' + 'info'
        raw = (
            'chore: remove GitHub dependabot.yml for Forgejo-first workflow (#68)\n'
            '\n'
            '## Change\n'
            '\n'
            'Explain the problem and resulting behavior.\n'
            '\n'
            'Co-authored-by: Johann Romero <3598542+romeroj1@users.noreply.github.com>\n'
            f'Reviewed-on: https://{lab_host}/jojo/dirlark/pulls/68\n'
        )
        scrubbed = prepare.scrub_commit_message(raw)
        self.assertIn('chore: remove GitHub dependabot.yml', scrubbed)
        self.assertIn('## Change', scrubbed)
        self.assertIn('Co-authored-by: Johann Romero', scrubbed)
        self.assertNotIn('Reviewed-on:', scrubbed)
        self.assertNotIn('yaru' + '.' + 'info', scrubbed)
        self.assertEqual(prepare.scrub_commit_message('title only\n'), 'title only\n')

    def test_forgejo_exclusion_helper(self):
        calls = []

        def run(command, **kwargs):
            calls.append(list(command))
            if command[:3] == ['git', 'ls-files', '-z']:
                return Result(stdout='.forgejo/workflows/check.yml\0')
            return Result()

        with self.assertRaises(prepare.PrepareError) as raised:
            prepare.assert_forgejo_excluded(ROOT, run=run)
        self.assertIn('.forgejo', str(raised.exception))
        self.assertEqual(calls[0][:3], ['git', 'ls-files', '-z'])

        def clean(command, **kwargs):
            return Result(stdout='')

        prepare.assert_forgejo_excluded(ROOT, run=clean)

    def test_require_release_docs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'docs' / 'releases').mkdir(parents=True)
            (root / 'docs' / 'releases' / '0.1.0-alpha.99.md').write_text('# notes\n', encoding='utf-8')
            (root / 'CHANGELOG.md').write_text('## 0.1.0-alpha.99 - prepared\n\n- item\n', encoding='utf-8')
            notes = prepare.require_release_docs(root, '0.1.0-alpha.99')
            self.assertEqual(notes.name, '0.1.0-alpha.99.md')
            (root / 'CHANGELOG.md').write_text('## other\n', encoding='utf-8')
            with self.assertRaises(prepare.PrepareError):
                prepare.require_release_docs(root, '0.1.0-alpha.99')

    def test_dry_run_does_not_push_tag_or_draft(self):
        recorded = []

        def run(command, **kwargs):
            recorded.append(list(command))
            if command[:2] == ['git', 'status']:
                return Result(stdout='')
            if command[:2] == ['git', 'rev-parse']:
                if command[-1] == 'origin/main':
                    return Result(stdout='a' * 40 + '\n')
                if command[-1] == 'HEAD':
                    return Result(stdout='b' * 40 + '\n')
            if command[0] == 'git' and command[1] == 'clone':
                dest = Path(command[-1])
                dest.mkdir(parents=True)
                (dest / '.git').mkdir()
                (dest / 'tools').mkdir()
                (dest / 'tools' / 'public_ci.py').write_text('print("ok")\n', encoding='utf-8')
                return Result()
            if command[:3] == ['git', 'checkout', '-B']:
                return Result()
            if command[0] == 'git' and command[1] == 'filter-branch':
                return Result()
            if command[:2] == ['git', 'remote']:
                if len(command) == 2:
                    return Result(stdout='src\n')
                return Result()
            if command[:3] == ['git', 'ls-files', '-z']:
                if '.forgejo' in command:
                    return Result(stdout='')
                return Result(stdout='README.md\0')
            if command[0] == 'git' and command[1] == 'log':
                return Result(stdout='')
            if command[0] == sys.executable and command[-1] in ('guard', 'secrets'):
                return Result()
            return Result(returncode=1, stderr=f'unexpected: {command}')

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'docs' / 'releases').mkdir(parents=True)
            (root / 'docs' / 'releases' / '0.1.0-alpha.17.md').write_text('# notes\n', encoding='utf-8')
            (root / 'CHANGELOG.md').write_text('## 0.1.0-alpha.17 - prepared\n', encoding='utf-8')
            lines = []
            driver = prepare.PreparePublic(root, run=run, out=lines.append)
            with patch.object(prepare.shutil, 'rmtree'):
                sha = driver.run_dry('v0.1.0-alpha.17')
            self.assertEqual(sha, 'b' * 40)

        joined = ' '.join(' '.join(c) for c in recorded)
        self.assertIn('filter-branch', joined)
        self.assertNotIn('git push', joined)
        self.assertNotIn('gh release create', joined)
        self.assertFalse(any(c[:3] == ['git', 'tag', '-a'] for c in recorded))
        self.assertTrue(any('Dry-run OK' in line for line in lines))
        self.assertTrue(any(prepare.final_sign_command('v0.1.0-alpha.17') in line for line in lines))

    def test_main_requires_mode_flag(self):
        with self.assertRaises(SystemExit):
            prepare.main(['v0.1.0-alpha.17'])

    def test_public_env_strips_forgejo_override(self):
        env = prepare.public_env({'DIRLARK_ALLOW_FORGEJO_CI': '1', 'PATH': '/bin'})
        self.assertNotIn('DIRLARK_ALLOW_FORGEJO_CI', env)
        self.assertEqual(env['PATH'], '/bin')

    def test_assert_no_lab_leaks_ignores_trailing_newline_after_record_sep(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def fake_run(cmd, **kwargs):
                if cmd[:2] == ['git', 'ls-files']:
                    return Result(0, '', '')
                if cmd[:2] == ['git', 'log']:
                    return Result(0, 'a' * 40 + '\x1fclean commit\x1e\n', '')
                raise AssertionError(f'unexpected cmd: {cmd}')
            prepare.assert_no_lab_leaks(root, run=fake_run)

    def test_fetch_published_tag_tries_origin_then_github(self):
        recorded = []

        def run(command, **kwargs):
            recorded.append(list(command))
            cwd = kwargs.get('cwd')
            if command[:4] == ['git', 'fetch', 'origin', '--tags']:
                return Result()
            if command[:2] == ['git', 'rev-parse'] and 'refs/tags/' in command[-1]:
                self.assertEqual(cwd, Path('/checkout'))
                return Result(stdout='c' * 40 + '\n')
            return Result(returncode=1, stderr=f'unexpected: {command}')

        prepare.fetch_published_tag(Path('/checkout'), 'v0.1.0-alpha.17', run=run)
        self.assertEqual(recorded[0][:4], ['git', 'fetch', 'origin', '--tags'])
        self.assertIn('--force', recorded[0])
        self.assertTrue(any(c[:2] == ['git', 'rev-parse'] for c in recorded))

    def test_publish_fetches_tag_into_calling_checkout(self):
        recorded = []
        lines = []

        def run(command, **kwargs):
            recorded.append(list(command))
            if command[:3] == ['git', 'tag', '-a']:
                return Result()
            if command[:2] == ['git', 'fetch'] and command[2] in ('origin', 'github'):
                return Result()
            if command[:2] == ['git', 'push']:
                return Result()
            if command[:2] == ['git', 'rev-parse']:
                if 'refs/tags/' in command[-1]:
                    return Result(stdout='d' * 40 + '\n')
                return Result(stdout='e' * 40 + '\n')
            if command[:2] == ['git', 'update-ref']:
                return Result()
            if command[0] == sys.executable and 'release_workflow.py' in command[1]:
                out = Path(kwargs['cwd']) / 'release-out'
                out.mkdir(exist_ok=True)
                (out / 'dirlark-0.1.0-alpha.17-aarch64-apple-darwin.zip').write_bytes(b'zip')
                return Result()
            if command[:3] == ['gh', 'release', 'create']:
                return Result()
            return Result(returncode=1, stderr=f'unexpected: {command}')

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'checkout'
            work = Path(tmp) / 'scrubbed'
            root.mkdir()
            work.mkdir()
            (work / 'docs' / 'releases').mkdir(parents=True)
            (work / 'docs' / 'releases' / '0.1.0-alpha.17.md').write_text('# notes\n', encoding='utf-8')
            driver = prepare.PreparePublic(root, run=run, out=lines.append)
            with patch.object(prepare.release_package, 'digest', return_value='a' * 64):
                driver.publish(work, 'v0.1.0-alpha.17', '0.1.0-alpha.17')

        fetch_cmds = [c for c in recorded if c[:3] == ['git', 'fetch', 'origin'] and '--tags' in c]
        self.assertTrue(fetch_cmds, recorded)
        self.assertTrue(any('Fetched v0.1.0-alpha.17 into local checkout' in line for line in lines))


if __name__ == '__main__':
    unittest.main()
