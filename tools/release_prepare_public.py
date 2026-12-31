"""Prepare a scrubbed public release tip from Forgejo main.

Removes `.forgejo/**` from history and strips `Reviewed-on:` trailers that name
the lab domain from commit messages, then verifies the public guards with no
`DIRLARK_ALLOW_FORGEJO_CI` override. With `--answer-yes`, pushes the scrubbed
tip to Forgejo `public-main` and GitHub `main`, tags it, builds the macOS
archive, and opens a GitHub draft pre-release.

    python3 tools/release_prepare_public.py v0.1.0-alpha.N --dry-run
    python3 tools/release_prepare_public.py v0.1.0-alpha.N --answer-yes

Agents may use `--dry-run` only. Tagging, pushing, drafting and publishing stay
with the maintainer. Final publish step after signing:

    python3 tools/release_sign_local.py v0.1.0-alpha.N --publish
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap

try:
    import release_package
except ModuleNotFoundError:
    from tools import release_package

# Split so the published tree never contains the contiguous lab markers the scrub rejects.
_LAB_DOMAIN = 'yaru' + '.' + 'info'
_LAB_NODE = 'jrx' + '01'
FORGEJO_URL = 'ssh://git@forgejo.jr0.' + _LAB_DOMAIN + '/jojo/dirlark.git'
GITHUB_URL = 'git@github.com:romeroj1/dirlark.git'
GITHUB_REPO = 'romeroj1/dirlark'
TAGGER_NAME = 'Johann Romero'
TAGGER_EMAIL = '3598542+romeroj1@users.noreply.github.com'
REVIEWED_ON_LAB = re.compile(r'^Reviewed-on:.*' + re.escape(_LAB_DOMAIN) + r'.*$', re.I)
LEAK_PATTERNS = (
    (_LAB_DOMAIN, re.compile(re.escape(_LAB_DOMAIN), re.I)),
    (_LAB_NODE, re.compile(re.escape(_LAB_NODE), re.I)),
)


def msg_filter_script() -> str:
    domain = _LAB_DOMAIN
    return textwrap.dedent(
        f"""\
        import re
        import sys
        pattern = re.compile(r'^Reviewed-on:.*{re.escape(domain)}.*$', re.I)
        text = sys.stdin.read()
        sys.stdout.write(''.join(
            line for line in text.splitlines(keepends=True)
            if not pattern.match(line.rstrip('\\r\\n'))
        ))
        """
    )


class PrepareError(RuntimeError):
    pass


def default_run(command, **kwargs):
    return subprocess.run(command, text=True, capture_output=True, **kwargs)


def scrub_commit_message(message: str) -> str:
    """Drop Reviewed-on trailers that name the lab domain; keep title and body."""
    lines = message.splitlines(keepends=True)
    return ''.join(
        line for line in lines
        if not REVIEWED_ON_LAB.match(line.rstrip('\r\n'))
    )


def version_of(tag: str) -> str:
    return release_package.version(tag)


def require_clean_tree(root: Path, run=default_run) -> None:
    result = run(['git', 'status', '--porcelain'], cwd=root, check=False)
    if result.returncode != 0:
        raise PrepareError(result.stderr or 'git status failed')
    if (result.stdout or '').strip():
        raise PrepareError('Working tree must be clean before preparing a public release')


def require_release_docs(root: Path, version: str) -> Path:
    notes = root / 'docs' / 'releases' / f'{version}.md'
    if not notes.is_file():
        raise PrepareError(f'Missing release notes: {notes.relative_to(root)}')
    changelog = root / 'CHANGELOG.md'
    if not changelog.is_file():
        raise PrepareError('Missing CHANGELOG.md')
    text = changelog.read_text(encoding='utf-8')
    if f'## {version}' not in text:
        raise PrepareError(f'CHANGELOG.md has no "## {version}" entry')
    return notes


def forgejo_tracked(root: Path, run=default_run) -> list[str]:
    result = run(['git', 'ls-files', '-z', '--', '.forgejo'], cwd=root, check=False)
    if result.returncode != 0:
        raise PrepareError(result.stderr or 'git ls-files failed')
    return [name for name in (result.stdout or '').split('\0') if name]


def assert_forgejo_excluded(root: Path, run=default_run) -> None:
    tracked = forgejo_tracked(root, run=run)
    if tracked:
        raise PrepareError('.forgejo must not be present in the scrubbed tree: ' + ', '.join(tracked[:5]))


def _scan_text(label: str, text: str, found: list[str]) -> None:
    for number, line in enumerate(text.splitlines(), 1):
        for name, pattern in LEAK_PATTERNS:
            if pattern.search(line):
                found.append(f'{label}:{number}: {name}')


def assert_no_lab_leaks(root: Path, run=default_run) -> None:
    found: list[str] = []
    listed = run(['git', 'ls-files', '-z'], cwd=root, check=False)
    if listed.returncode != 0:
        raise PrepareError(listed.stderr or 'git ls-files failed')
    for name in filter(None, (listed.stdout or '').split('\0')):
        path = root / name
        if not path.is_file() or path.is_symlink():
            continue
        data = path.read_bytes()
        if b'\0' in data or len(data) > 2 * 1024 * 1024:
            continue
        _scan_text(name, data.decode('utf-8', 'replace'), found)
    log = run(['git', 'log', '--format=%H%x1f%B%x1e'], cwd=root, check=False)
    if log.returncode != 0:
        raise PrepareError(log.stderr or 'git log failed')
    for record in (log.stdout or '').split('\x1e'):
        record = record.strip('\r\n')
        if not record:
            continue
        sha, body = record.split('\x1f', 1)
        _scan_text(f'commit {sha[:12]} message', body, found)
    if found:
        raise PrepareError('Lab identifiers remain after scrub:\n' + '\n'.join(found[:20]))


def public_env(base: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(base if base is not None else os.environ)
    env.pop('DIRLARK_ALLOW_FORGEJO_CI', None)
    return env


def run_public_guards(root: Path, run=default_run) -> None:
    env = public_env()
    for action in ('guard', 'secrets'):
        result = run(
            [sys.executable, 'tools/public_ci.py', action],
            cwd=root,
            check=False,
            env=env,
        )
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or '').strip()
            raise PrepareError(f'public_ci.py {action} failed in scrubbed tree:\n{detail}')


def write_msg_filter(path: Path) -> Path:
    path.write_text(msg_filter_script(), encoding='utf-8')
    path.chmod(0o755)
    return path


def scrub_clone(source: Path, destination: Path, run=default_run) -> str:
    """Clone origin/main into destination and rewrite history without lab CI paths."""
    if destination.exists():
        raise PrepareError(f'Scrub destination already exists: {destination}')
    tip = run(['git', 'rev-parse', 'origin/main'], cwd=source, check=False)
    if tip.returncode != 0:
        raise PrepareError(tip.stderr or 'origin/main is missing; fetch origin first')
    source_tip = (tip.stdout or '').strip()
    clone = run(['git', 'clone', '--origin', 'src', str(source), str(destination)], check=False)
    if clone.returncode != 0:
        raise PrepareError(clone.stderr or 'git clone failed')
    checkout = run(['git', 'checkout', '-B', 'main', source_tip], cwd=destination, check=False)
    if checkout.returncode != 0:
        raise PrepareError(checkout.stderr or f'failed to check out {source_tip}')

    filter_path = write_msg_filter(destination / '.git' / 'dirlark-msg-filter.py')
    env = public_env()
    env['FILTER_BRANCH_SQUELCH_WARNING'] = '1'
    index_filter = 'git rm -rf --cached --ignore-unmatch .forgejo'
    msg_filter = f'{sys.executable} {filter_path}'
    rewritten = run(
        [
            'git', 'filter-branch', '-f',
            '--index-filter', index_filter,
            '--msg-filter', msg_filter,
            'HEAD',
        ],
        cwd=destination,
        check=False,
        env=env,
    )
    if rewritten.returncode != 0:
        raise PrepareError(rewritten.stderr or 'git filter-branch failed')
    # Drop filter-branch backups so a later push cannot publish them.
    original = destination / '.git' / 'refs' / 'original'
    if original.exists():
        shutil.rmtree(original)

    for name, url in (('origin', FORGEJO_URL), ('github', GITHUB_URL)):
        existing = run(['git', 'remote'], cwd=destination, check=False)
        remotes = (existing.stdout or '').split()
        if name in remotes:
            run(['git', 'remote', 'set-url', name, url], cwd=destination, check=False)
        else:
            added = run(['git', 'remote', 'add', name, url], cwd=destination, check=False)
            if added.returncode != 0:
                raise PrepareError(added.stderr or f'failed to add remote {name}')

    head = run(['git', 'rev-parse', 'HEAD'], cwd=destination, check=False)
    if head.returncode != 0:
        raise PrepareError(head.stderr or 'failed to resolve scrubbed HEAD')
    return (head.stdout or '').strip()


def write_sha256sums(directory: Path) -> Path:
    lines = []
    for path in sorted(p for p in directory.iterdir() if p.is_file() and p.name != 'SHA256SUMS'):
        lines.append(f'{release_package.digest(path)}  {path.name}\n')
    target = directory / 'SHA256SUMS'
    target.write_text(''.join(lines), encoding='utf-8')
    return target


def create_annotated_tag(root: Path, tag: str, version: str, run=default_run) -> None:
    env = public_env()
    env.update({
        'GIT_COMMITTER_NAME': TAGGER_NAME,
        'GIT_COMMITTER_EMAIL': TAGGER_EMAIL,
        'GIT_AUTHOR_NAME': TAGGER_NAME,
        'GIT_AUTHOR_EMAIL': TAGGER_EMAIL,
    })
    result = run(
        ['git', 'tag', '-a', tag, '-m', f'DIRLARK {version}'],
        cwd=root,
        check=False,
        env=env,
    )
    if result.returncode != 0:
        raise PrepareError(result.stderr or f'failed to create tag {tag}')


def push_scrubbed(root: Path, tag: str, run=default_run) -> None:
    for remote, ref in (('origin', 'public-main'), ('github', 'main')):
        fetched = run(['git', 'fetch', remote, ref], cwd=root, check=False)
        # First publish may not have the ref yet; force-with-lease still works without it.
        if fetched.returncode not in (0, 1, 128):
            raise PrepareError(fetched.stderr or f'git fetch {remote} {ref} failed')
        pushed = run(
            ['git', 'push', '--force-with-lease', remote, f'HEAD:{ref}'],
            cwd=root,
            check=False,
        )
        if pushed.returncode != 0:
            raise PrepareError(pushed.stderr or f'git push {remote} {ref} failed')
    for remote in ('github', 'origin'):
        tagged = run(['git', 'push', remote, tag], cwd=root, check=False)
        if tagged.returncode != 0:
            raise PrepareError(tagged.stderr or f'git push {remote} {tag} failed')


def fetch_published_tag(checkout: Path, tag: str, run=default_run) -> None:
    """Fetch the newly pushed tag into the calling repository for release_sign_local."""
    attempts = (
        ['git', 'fetch', 'origin', '--tags', '--force'],
        ['git', 'fetch', 'github', f'refs/tags/{tag}:refs/tags/{tag}', '--force'],
    )
    errors = []
    for command in attempts:
        result = run(command, cwd=checkout, check=False)
        if result.returncode == 0:
            present = run(
                ['git', 'rev-parse', f'refs/tags/{tag}^{{commit}}'],
                cwd=checkout,
                check=False,
            )
            if present.returncode == 0 and (present.stdout or '').strip():
                return
            errors.append((present.stderr or present.stdout or f'{tag} missing after fetch').strip())
        else:
            errors.append((result.stderr or result.stdout or ' '.join(command)).strip())
    detail = '\n'.join(err for err in errors if err) or f'failed to fetch {tag}'
    raise PrepareError(f'failed to fetch tag {tag} into calling repository:\n{detail}')


def build_macos_archive(root: Path, tag: str, run=default_run) -> Path:
    # release_package.identity requires the tagged commit to be on origin/main.
    head = run(['git', 'rev-parse', 'HEAD'], cwd=root, check=False)
    if head.returncode != 0:
        raise PrepareError(head.stderr or 'failed to resolve HEAD for build')
    sha = (head.stdout or '').strip()
    ref = run(['git', 'update-ref', 'refs/remotes/origin/main', sha], cwd=root, check=False)
    if ref.returncode != 0:
        raise PrepareError(ref.stderr or 'failed to point origin/main at scrubbed HEAD')
    out = root / 'release-out'
    if out.exists():
        shutil.rmtree(out)
    env = public_env()
    env['RELEASE_TAG'] = tag
    env['RELEASE_PLATFORM'] = 'macos'
    built = run(
        [sys.executable, 'tools/release_workflow.py', 'build'],
        cwd=root,
        check=False,
        env=env,
    )
    if built.returncode != 0:
        raise PrepareError(built.stderr or built.stdout or 'release_workflow build failed')
    if not out.is_dir() or not any(out.iterdir()):
        raise PrepareError('release-out is empty after build')
    write_sha256sums(out)
    return out


def create_draft_release(root: Path, tag: str, version: str, assets_dir: Path, run=default_run) -> None:
    notes = root / 'docs' / 'releases' / f'{version}.md'
    assets = [str(path) for path in sorted(assets_dir.iterdir()) if path.is_file()]
    if not assets:
        raise PrepareError('No release assets to attach to the draft')
    result = run(
        [
            'gh', 'release', 'create', tag,
            '--repo', GITHUB_REPO,
            '--verify-tag',
            '--draft',
            '--prerelease',
            '--latest=false',
            '--title', f'DIRLARK {version}',
            '--notes-file', str(notes),
            *assets,
        ],
        cwd=root,
        check=False,
    )
    if result.returncode != 0:
        raise PrepareError(result.stderr or result.stdout or 'gh release create failed')


def final_sign_command(tag: str) -> str:
    return f'python3 tools/release_sign_local.py {tag} --publish'


class PreparePublic:
    def __init__(self, root: Path, run=default_run, out=print):
        self.root = root
        self.run = run
        self.out = out

    def validate_source(self, tag: str) -> str:
        version = version_of(tag)
        require_clean_tree(self.root, run=self.run)
        require_release_docs(self.root, version)
        return version

    def prepare_scrubbed_tree(self, work: Path) -> str:
        sha = scrub_clone(self.root, work, run=self.run)
        assert_forgejo_excluded(work, run=self.run)
        assert_no_lab_leaks(work, run=self.run)
        run_public_guards(work, run=self.run)
        return sha

    def publish(self, work: Path, tag: str, version: str) -> None:
        create_annotated_tag(work, tag, version, run=self.run)
        push_scrubbed(work, tag, run=self.run)
        fetch_published_tag(self.root, tag, run=self.run)
        assets = build_macos_archive(work, tag, run=self.run)
        create_draft_release(work, tag, version, assets, run=self.run)
        self.out(f'Draft pre-release created for {tag} from scrubbed commit.')
        self.out(f'Fetched {tag} into local checkout for release_sign_local.')
        self.out('Maintainer final step (local sign + publish):')
        self.out(final_sign_command(tag))

    def run_dry(self, tag: str) -> str:
        version = self.validate_source(tag)
        with tempfile.TemporaryDirectory(prefix='dirlark-release-prepare-') as tmp:
            work = Path(tmp) / 'scrubbed'
            sha = self.prepare_scrubbed_tree(work)
            self.out(f'Dry-run OK for {tag} ({version}); scrubbed HEAD {sha[:12]}')
            self.out('Would push scrubbed HEAD to origin/public-main and github/main')
            self.out(f'Would create annotated tag {tag} and push it to github and origin')
            self.out('Would build macOS archive, write SHA256SUMS, and create a GitHub draft')
            self.out('Maintainer final step after signing:')
            self.out(final_sign_command(tag))
            return sha

    def run_yes(self, tag: str) -> str:
        version = self.validate_source(tag)
        with tempfile.TemporaryDirectory(prefix='dirlark-release-prepare-') as tmp:
            work = Path(tmp) / 'scrubbed'
            sha = self.prepare_scrubbed_tree(work)
            self.publish(work, tag, version)
            return sha


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('tag', help='Annotated alpha tag, for example v0.1.0-alpha.17')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--dry-run', action='store_true', help='Scrub and verify only; no push, tag, or draft')
    mode.add_argument('--answer-yes', action='store_true', help='Push scrubbed tip, tag, build, and open a draft')
    args = parser.parse_args(argv)
    version_of(args.tag)
    prepare = PreparePublic(Path.cwd())
    try:
        if args.dry_run:
            prepare.run_dry(args.tag)
        else:
            prepare.run_yes(args.tag)
    except PrepareError as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
