import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from test_release import ROOT, publication_env


def wait_file(path):
    deadline = time.monotonic() + 5
    while not path.exists():
        if time.monotonic() >= deadline:
            raise AssertionError(f'No registry observation: {path.name}')
        time.sleep(0.005)


class Stage2aReleaseTests(unittest.TestCase):
    def registry(self, directory):
        skopeo = directory/'skopeo'
        skopeo.write_text('''#!/usr/bin/env python3
import hashlib,json,os,sys,time
from pathlib import Path
args=sys.argv[1:];root=Path(os.environ['REGISTRY_DIR'])
if args[0]=='manifest-digest':
 print('sha256:'+hashlib.sha256(Path(args[1]).read_bytes()).hexdigest())
 if os.environ.get('FAIL_PUBLISHED_DIGEST')=='true' and Path(args[1]).name=='published-index.json': sys.exit(1)
elif '--raw' in args:
 if not (root/'remote').exists():
  (root/'missing').touch()
  print('manifest unknown',file=sys.stderr);sys.exit(1)
 print((root/'remote').read_text(),end='')
elif args[0]=='copy':
 if os.environ.get('PAUSE_COPY')=='true':
  (root/'copy-started').touch()
  deadline=time.monotonic()+5
  while not (root/'allow-copy').exists():
   if time.monotonic()>deadline: sys.exit(2)
   time.sleep(.005)
 with (root/'copies').open('a') as f: f.write(args[-2]+'\\n')
 (root/'remote').write_bytes(Path(args[-2]).read_bytes())
 if os.environ.get('PAUSE_AFTER_COPY')=='true':
  (root/'copied').touch()
  deadline=time.monotonic()+5
  while not (root/'allow-verify').exists():
   if time.monotonic()>deadline: sys.exit(2)
   time.sleep(.005)
 if os.environ.get('REPLACE_AFTER_COPY')=='true':
  (root/'remote').write_text(json.dumps(dict(json.loads(Path(args[-2]).read_text()), different=True)))
elif '--config' in args:
 arch=args[args.index('--override-arch')+1]
 if arch==os.environ.get('BAD_ARCH'):
  if os.environ.get('BAD_MODE')=='inspect': sys.exit(1)
  print('{}');sys.exit(0)
 print(json.dumps({'config':{'Labels':{
 'org.opencontainers.image.revision':os.environ['COMMIT'],
 'org.opencontainers.image.version':os.environ['TAG'],
 'org.opencontainers.image.created':os.environ['DATE']}}}))
else:sys.exit(3)
''')
        skopeo.chmod(0o755)
        index = dict(manifests=[dict(platform=dict(os='linux', architecture=arch, **variant))
                     for arch, variant in [('amd64', {}), ('arm64', {}), ('arm', dict(variant='v7'))]])
        first, second = directory/'first', directory/'second'
        first.write_text(json.dumps(index))
        second.write_text(json.dumps(dict(index, different=True)))
        env = dict(os.environ, PATH=f'{directory}:'+os.environ['PATH'], REGISTRY_DIR=str(directory),
                   COMMIT='a'*40, TAG='v1.2.3', DATE='2026-01-01T00:00:00Z',
                   **publication_env(directory))
        return first, second, env

    def command(self, archive):
        digest = 'sha256:'+hashlib.sha256(archive.read_bytes()).hexdigest()
        return ['bash', '-c', '''set -euo pipefail
source scripts/release_image.sh
publish_exact_tag docker://test:v1.2.3 "$1" "$2"
''', 'test-publisher', str(archive), digest]

    def test_competing_workflow_writer_cannot_replace_observed_missing_tag(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            first, second, env = self.registry(directory)
            states = [directory/'state1', directory/'state2']
            for state in states:
                state.mkdir()
            with subprocess.Popen(self.command(first), cwd=ROOT, env=dict(env, RELEASE_STATE_DIR=str(states[0]), PAUSE_COPY='true'),
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as writer1:
                try:
                    wait_file(directory/'copy-started')  # writer 1 already observed absence
                    with subprocess.Popen(self.command(second), cwd=ROOT, env=dict(env, RELEASE_STATE_DIR=str(states[1])),
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as writer2:
                        # Writer 2 starts in the check/push window. The production
                        # publication lock must prevent its competing observation.
                        time.sleep(.1)
                        self.assertIsNone(writer2.poll(), 'competing writer bypassed publication lock')
                        (directory/'allow-copy').touch()
                        _, err1 = writer1.communicate(timeout=5)
                        _, err2 = writer2.communicate(timeout=5)
                        self.assertEqual(writer1.returncode, 0, err1)
                        self.assertNotEqual(writer2.returncode, 0, err2)
                finally:
                    (directory/'allow-copy').touch()
                self.assertEqual((directory/'remote').read_bytes(), first.read_bytes())
                self.assertEqual((directory/'copies').read_text().splitlines(), [str(first)])

    def test_post_push_digest_check_detects_external_replacement(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            first, _, env = self.registry(directory)
            result = subprocess.run(self.command(first), cwd=ROOT,
                                    env=dict(env, RELEASE_STATE_DIR=temp, REPLACE_AFTER_COPY='true'), capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue((directory/'copies').exists())
            self.assertIn(b'Published image digest differs', result.stderr)

    def test_independent_writer_after_copy_fails_digest_verification(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            first, second, env = self.registry(directory)
            with subprocess.Popen(self.command(first), cwd=ROOT,
                                  env=dict(env, RELEASE_STATE_DIR=temp, PAUSE_AFTER_COPY='true'),
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as publisher:
                try:
                    wait_file(directory/'copied')
                    # Independent registry authority bypasses the workflow lock.
                    (directory/'remote').write_bytes(second.read_bytes())
                finally:
                    (directory/'allow-verify').touch()
                _, error = publisher.communicate(timeout=5)
                self.assertNotEqual(publisher.returncode, 0, error)
                self.assertIn(b'Published image digest differs', error)
            self.assertEqual((directory/'copies').read_text().splitlines(), [str(first)])
            self.assertEqual((directory/'remote').read_bytes(), second.read_bytes())

    def test_post_copy_digest_command_failure_is_fatal(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            first, _, env = self.registry(directory)
            # Even matching stdout cannot turn a failed digest command into success.
            result = subprocess.run(self.command(first), cwd=ROOT,
                                    env=dict(env, RELEASE_STATE_DIR=temp, FAIL_PUBLISHED_DIGEST='true'),
                                    capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((directory/'remote').read_bytes(), first.read_bytes())

    def test_publication_requires_workflow_authority(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            first, _, env = self.registry(directory)
            for invalid in [dict(GITHUB_ACTIONS='false'), dict(GITHUB_JOB='preflight'),
                            dict(GITHUB_WORKFLOW_REF='test/repo/.github/workflows/other.yml@refs/heads/main')]:
                result = subprocess.run(self.command(first), cwd=ROOT,
                                        env=dict(env, RELEASE_STATE_DIR=temp, **invalid), capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((directory/'copies').exists())

    def test_every_architecture_metadata_failure_is_fatal_in_conditionals(self):
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            first, _, env = self.registry(directory)
            (directory/'remote').write_bytes(first.read_bytes())
            digest = 'sha256:'+hashlib.sha256(first.read_bytes()).hexdigest()
            command = ['bash', '-c', '''set -eu
source scripts/release_image.sh
if check_exact_tag docker://test:v1.2.3 "$1"; then exit 0; else exit 1; fi
''', 'test-metadata', digest]
            # Even without pipefail, a failed early inspect must remain fatal.
            for arch in ('amd64', 'arm64', 'arm'):
                for mode in ('inspect', 'labels'):
                    result = subprocess.run(command, cwd=ROOT,
                                            env=dict(env, RELEASE_STATE_DIR=temp, BAD_ARCH=arch, BAD_MODE=mode), capture_output=True)
                    self.assertNotEqual(result.returncode, 0, (arch, mode))

    def test_metrics_count_only_tracked_files(self):
        spec = importlib.util.spec_from_file_location('metrics', ROOT/'scripts/update_metrics.py')
        metrics = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(metrics)
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            subprocess.run(['git', 'init', '-q', str(directory)], check=True)
            (directory/'tracked.go').write_text('package example\n')
            (directory/'tracked_test.go').write_text('package example\nfunc TestExample() {}\n')
            subprocess.run(['git', '-C', str(directory), 'add', '.'], check=True)
            metrics.ROOT = directory
            before = metrics.measurements()
            (directory/'scratch.go').write_text('package example\n')
            (directory/'scratch_test.go').write_text('func TestUntracked() {}\n')
            self.assertEqual(metrics.measurements(), before)
            self.assertEqual(before['Tracked files'], 2)

    def test_release_smoke_executes_all_architectures(self):
        workflow = (ROOT/'.github/workflows/release.yml').read_text()
        step = workflow.split('- name: Execute packaged application on every image architecture\n', 1)[1]
        block = step.split('        run: |\n', 1)[1].split('\n      - ', 1)[0]
        script = '\n'.join(line[10:] for line in block.splitlines())
        with tempfile.TemporaryDirectory() as temp:
            directory = Path(temp)
            (directory/'scripts').mkdir()
            (directory/'scripts/docker_smoke.sh').write_text('''#!/usr/bin/env bash
set -eu
printf '%s\\n' "$SMOKE_PLATFORM" >> "$SMOKE_LOG"
''')
            mock = directory/'skopeo'
            mock.write_text('''#!/usr/bin/env bash
set -eu
printf '%s\\n' "$*" >> "$COPY_LOG"
''')
            mock.chmod(0o755)
            env = dict(os.environ, PATH=f'{directory}:'+os.environ['PATH'],
                       SMOKE_LOG=str(directory/'smoke.log'), COPY_LOG=str(directory/'copy.log'))
            subprocess.run(['bash', '-c', script], cwd=directory, env=env, check=True)
            self.assertEqual((directory/'smoke.log').read_text().splitlines(),
                             ['linux/amd64', 'linux/arm64', 'linux/arm/v7'])
            copies = (directory/'copy.log').read_text().splitlines()
            self.assertEqual(len(copies), 3)
            for arch, command in zip(('amd64', 'arm64', 'arm'), copies):
                self.assertIn(f'--override-arch {arch} ', command)
            self.assertIn('--override-variant v7 ', copies[-1])
            self.assertIn('docker/setup-qemu-action@', workflow)
            smoke = (ROOT/'scripts/docker_smoke.sh').read_text()
            for line in smoke.splitlines():
                if line.startswith('docker run ') or '$(docker run ' in line:
                    self.assertIn('--platform "$platform"', line)

    def test_windows_cleanup_is_executed_by_ci_and_release_gate(self):
        for path in ('.github/workflows/ci.yml', '.github/workflows/release.yml'):
            workflow = (ROOT/path).read_text()
            # Inspect the complete job, including nested YAML lines.
            windows = workflow.split('\n  windows-readiness:\n', 1)[1]
            windows = windows.split('\n  binaries:', 1)[0]
            self.assertIn('runs-on: windows-latest', windows)
            self.assertIn("go test ./cmd/mieru-dbby -run 'TestReady' -count=1", windows)
