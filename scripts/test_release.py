import hashlib
import json
import os
import re
from pathlib import Path
import subprocess
import tempfile
import unittest
from release_policy import aliases, artifacts, assets, validate, SUFFIXES

ROOT = Path(__file__).resolve().parents[1]


def publication_env(directory):
    return dict(GITHUB_ACTIONS='true', GITHUB_JOB='publish', GH_REPO='test/repo',
                GITHUB_WORKFLOW_REF='test/repo/.github/workflows/release.yml@refs/heads/main',
                RELEASE_PUBLICATION_LOCK=str(directory/'publication.lock'))


def release(tag, draft=False, prerelease=False):
    return dict(tag_name=tag, draft=draft, prerelease=prerelease)


class ReleasePolicyTests(unittest.TestCase):
    def test_strict_tags(self):
        for tag in ('v1.2.3', 'v0.0.0-rc.1', 'v1.2.3+build.2'):
            validate(tag)
        for tag in ('1.2.3', 'v01.2.3', 'v1.2.3-01', 'v1.2.3+', 'v1.2.3\n', 'v1.2.3;exit'):
            with self.assertRaises(ValueError):
                validate(tag)

    def test_alias_precedence_and_build_metadata(self):
        published = [release('v1.2.3+new')]
        self.assertEqual(aliases('v1.1.1', published), ['1.1'])
        self.assertEqual(aliases('v1.2.3+old', published), [])
        self.assertEqual(aliases('v1.2.3+new', published), [])
        self.assertEqual(aliases('v1.2.3', published), ['1.2', '1', 'latest'])
        self.assertEqual(aliases('v2.0.0-rc.1', published), [])
        published.append(release('v1.2.3'))
        self.assertEqual(aliases('v1.1.1', published), ['1.1'])
        self.assertEqual(aliases('v1.2.2', published), [])
        self.assertEqual(aliases('v1.2.3', published), ['1.2', '1', 'latest'])
        self.assertEqual(aliases('v1.10.0', published), ['1.10', '1', 'latest'])
        published += [release('v9.0.0', draft=True), release('v8.0.0-rc.1', prerelease=True)]
        self.assertEqual(aliases('v2.0.0', published), ['2.0', '2', 'latest'])

    def test_artifacts_and_duplicate_checksum_rejection(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            lines = []
            for suffix in SUFFIXES:
                name = f'mieru-dbby_v1.2.3_{suffix}'
                (directory / name).write_bytes(suffix.encode())
                lines.append(f'{hashlib.sha256(suffix.encode()).hexdigest()}  {name}\n')
            sums = directory / 'SHA256SUMS.txt'
            sums.write_text(''.join(lines))
            artifacts('v1.2.3', directory)
            sums.write_text(''.join(lines[:-1] + [lines[0]]))
            with self.assertRaises(ValueError):
                artifacts('v1.2.3', directory)
            sums.write_text(''.join(lines))
            (directory / 'extra').touch()
            with self.assertRaises(ValueError):
                artifacts('v1.2.3', directory)

    def test_partial_draft_resume_and_published_assets(self):
        with tempfile.TemporaryDirectory() as temp:
            expected, existing = Path(temp)/'expected', Path(temp)/'existing'
            expected.mkdir(); existing.mkdir()
            (expected/'a').write_bytes(b'a'); (expected/'b').write_bytes(b'b')
            (existing/'a').write_bytes(b'a')
            self.assertEqual(assets(release('v1.2.3', draft=True), expected, existing), ['b'])
            with self.assertRaises(ValueError):
                assets(release('v1.2.3'), expected, existing)
            (existing/'b').write_bytes(b'b')
            self.assertEqual(assets(release('v1.2.3'), expected, existing), [])
            (existing/'a').write_bytes(b'different')
            with self.assertRaises(ValueError):
                assets(release('v1.2.3', draft=True), expected, existing)

    def test_exact_image_rerun_digest_and_partial_publication(self):
        # Execute the production shell functions with a local registry double.
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            mock = directory/'skopeo'
            mock.write_text('''#!/usr/bin/env python3
import hashlib, json, os, sys
from pathlib import Path
args=sys.argv[1:]
root=Path(os.environ['RELEASE_STATE_DIR'])
if args[0]=='manifest-digest':
 print('sha256:'+hashlib.sha256(Path(args[1]).read_bytes()).hexdigest())
elif args[0]=='copy':
 (root/'copied').touch()
 (root/'remote').write_bytes((root/'candidate').read_bytes())
elif '--raw' in args:
 mode=os.environ['MODE']
 if mode=='error': print('unauthorized',file=sys.stderr);sys.exit(1)
 if not (root/'remote').exists(): print('manifest unknown',file=sys.stderr);sys.exit(1)
 print((root/'remote').read_text(),end='')
elif '--config' in args:
 print(json.dumps({'config':{'Labels':{
 'org.opencontainers.image.revision':os.environ['COMMIT'],
 'org.opencontainers.image.version':os.environ['TAG'],
 'org.opencontainers.image.created':os.environ['DATE']}}}))
else: sys.exit(2)
''')
            mock.chmod(0o755)
            index = dict(manifests=[dict(platform=dict(os='linux', architecture=arch, **variant))
                         for arch, variant in [('amd64', {}), ('arm64', {}), ('arm', dict(variant='v7'))]])
            data = json.dumps(index).encode()
            (directory/'candidate').write_bytes(data)
            digest = 'sha256:'+hashlib.sha256(data).hexdigest()
            env = dict(os.environ, PATH=f'{directory}:'+os.environ['PATH'], RELEASE_STATE_DIR=temp,
                       COMMIT='a'*40, TAG='v1.2.3', DATE='2026-01-01T00:00:00Z', MODE='normal', DIGEST=digest,
                       **publication_env(directory))
            command = 'set -euo pipefail; source scripts/release_image.sh; publish_exact_tag docker://test:v1.2.3 archive "$DIGEST"'
            def run(ok):
                result = subprocess.run(['bash', '-c', command], cwd=ROOT, env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, ok, result.stderr)
            # Missing exact tag: recover a partial publication by copying once.
            run(True)
            self.assertTrue((directory/'copied').exists())
            (directory/'copied').unlink()
            run(True)  # Identical digest: skip the write entirely.
            self.assertFalse((directory/'copied').exists())
            (directory/'remote').write_bytes(json.dumps(dict(index, changed=True)).encode())
            run(False)  # Same platforms and labels, different digest: refuse.
            self.assertFalse((directory/'copied').exists())
            env['MODE'] = 'error'
            run(False)
            self.assertFalse((directory/'copied').exists())

    def test_read_only_preflight_runs_all_checks(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory/'scripts').symlink_to(ROOT/'scripts', target_is_directory=True)
            dist = directory/'dist'
            dist.mkdir()
            lines = []
            for suffix in SUFFIXES:
                name = f'mieru-dbby_v1.2.3_{suffix}'
                (dist/name).write_bytes(suffix.encode())
                lines.append(f'{hashlib.sha256(suffix.encode()).hexdigest()}  {name}\n')
            (dist/'SHA256SUMS.txt').write_text(''.join(lines))
            bin_dir = directory/'bin'
            bin_dir.mkdir()
            gh = bin_dir/'gh'
            gh.write_text('''#!/usr/bin/env python3
import json, os, sys
args=sys.argv[1:]
if args[0]!='api': raise SystemExit('unexpected remote mutation')
if any('/git/ref/tags/' in arg for arg in args):
 print(json.dumps({'type':'commit','sha':os.environ['REMOTE_COMMIT']}))
elif args[1]=='repos/test/repo': print(os.environ.get('PUSH_ACCESS','true'))
elif any('/releases?' in arg for arg in args): print('[[]]')
else: raise SystemExit('unexpected API request')
''')
            skopeo = bin_dir/'skopeo'
            skopeo.write_text('''#!/usr/bin/env python3
import hashlib, json, os, sys
from pathlib import Path
args=sys.argv[1:]
if args[0]=='manifest-digest':
 print('sha256:'+hashlib.sha256(Path(args[1]).read_bytes()).hexdigest())
elif '--raw' in args:
 if args[-1].startswith('docker://'):
  print('manifest unknown',file=sys.stderr);sys.exit(1)
 print(json.dumps({'manifests':[{'platform':dict(os='linux',architecture=arch,**variant)} for arch,variant in [('amd64',{}),('arm64',{}),('arm',{'variant':'v7'})]]}))
elif '--config' in args:
 print(json.dumps({'config':{'Labels':{
 'org.opencontainers.image.revision':os.environ['COMMIT'],
 'org.opencontainers.image.version':os.environ['TAG'],
 'org.opencontainers.image.created':os.environ['IMAGE_DATE']}}}))
else: raise SystemExit('unexpected registry mutation')
''')
            for program in (gh, skopeo):
                program.chmod(0o755)
            env = dict(os.environ, PATH=f'{bin_dir}:'+os.environ['PATH'], RELEASE_STATE_DIR=str(directory/'state'),
                       GH_REPO='test/repo', IMAGE='ghcr.io/test/image', TAG='v1.2.3', DOCKER_VERSION='v1.2.3',
                       COMMIT='a'*40, REMOTE_COMMIT='a'*40, DATE='2026-01-01T00:00:00Z', IMAGE_DATE='2026-01-01T00:00:00Z')
            def run(ok):
                result = subprocess.run(['bash', 'scripts/release_preflight.sh'], cwd=directory, env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, ok, result.stderr)
            run(True)
            state = directory/'state'
            self.assertEqual((state/'rolling-aliases.txt').read_text(), '1.2\n1\nlatest\n')
            self.assertEqual(len((state/'missing-assets.txt').read_text().splitlines()), 8)
            env['PUSH_ACCESS'] = 'false'
            run(False)  # A draft-hidden listing must never be treated as absence.
            env['PUSH_ACCESS'] = 'true'
            env['REMOTE_COMMIT'] = 'b'*40
            run(False)
            env['REMOTE_COMMIT'] = 'a'*40
            env['IMAGE_DATE'] = 'different timestamp'
            run(False)
            env['IMAGE_DATE'] = env['DATE']
            (dist/f'mieru-dbby_v1.2.3_{SUFFIXES[0]}').write_bytes(b'tampered')
            run(False)

    def test_workflow_gates_and_shell_syntax(self):
        workflow = (ROOT/'.github/workflows/release.yml').read_text()
        preflight = workflow.split('\n  preflight:\n')[1].split('\n  publish:\n')[0]
        publish = workflow.split('\n  publish:\n')[1]
        self.assertNotIn('\n    if:', preflight)
        self.assertIn('contents: write', preflight)
        self.assertIn('packages: read', preflight)
        self.assertIn('bash scripts/release_preflight.sh', preflight)
        self.assertIn('needs: [prepare, binaries, docker, preflight, windows-readiness]', publish)
        self.assertIn("if: needs.prepare.outputs.publish == 'true'", publish)
        self.assertIn('bash scripts/release_publish.sh', publish)
        self.assertIn('packages: write', publish)
        # Every repository publisher must share the same exclusion boundary.
        writers = sum(len(re.findall(r'^\s+packages:\s+write\s*$', path.read_text(), re.M))
                      for path in (ROOT/'.github/workflows').glob('*.yml'))
        self.assertEqual(writers, 1, 'another workflow can bypass publication serialization')
        self.assertIn('concurrency:\n  group: mieru-dbby-release\n  queue: max', workflow)
        self.assertIn('SOURCE_DATE_EPOCH', workflow)
        self.assertIn('rewrite-timestamp=true', workflow)
        ci = (ROOT/'.github/workflows/ci.yml').read_text()
        for required in ('test -z "$(gofmt -l .)"', 'unittest discover', 'docker build', 'bash scripts/docker_smoke.sh'):
            self.assertIn(required, ci)
        for path in (ROOT/'scripts').glob('*.sh'):
            subprocess.run(['bash', '-n', str(path)], check=True)
        # Compile every inline shell block without executing or expanding it.
        for text in (workflow, ci):
            lines = text.splitlines()
            for i, line in enumerate(lines):
                if line.strip() != 'run: |':
                    continue
                indent = len(line)-len(line.lstrip())
                block = []
                for following in lines[i+1:]:
                    if following.strip() and len(following)-len(following.lstrip()) <= indent:
                        break
                    block.append(following[indent+2:])
                subprocess.run(['bash', '-n'], input='\n'.join(block), text=True, check=True)


if __name__ == '__main__':
    unittest.main()
