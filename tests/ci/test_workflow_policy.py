"""Exercise workflow conditions and source guards in isolated fixtures."""

# Run with: python3 -m unittest discover -s tests/ci -v
# Requires PyYAML. Fixtures mock Git, Docker and external services.
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[2]
class WorkflowPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.travis = yaml.safe_load((ROOT / '.travis.yml').read_text())
        files = [p for p in (ROOT / '.github/workflows').glob('*') if p.name in {
            'opflex-images.yml', 'aci-containers-images.yml', 'acc-provision-tag-publish.yml'}]
        cls.workflow = yaml.safe_load(files[0].read_text()) if files else None
        cls.workflow_text = files[0].read_text() if files else ''
        cls.repo = ('opflex' if 'OpFlex' in cls.workflow_text else 'aci-containers' if 'aci-containers CI' in cls.workflow_text else 'acc-provision')

    def test_travis_is_unconditionally_retired(self):
        self.assertEqual(self.travis['if'], 'false')

    def test_actual_shell_blocks_parse(self):
        if not self.workflow:
            return
        for job in self.workflow['jobs'].values():
            for step in job['steps']:
                if 'run' in step:
                    script = re.sub(r'\$\{\{.*?\}\}', 'fixture', step['run'])
                    result = subprocess.run(['bash', '-n'], input=script, text=True, capture_output=True)
                    self.assertEqual(result.returncode, 0, f"{step['name']}: {result.stderr}")

    def test_actual_source_validation_guards(self):
        if not self.workflow:
            return
        jobs = self.workflow['jobs']
        job = jobs['validate-source' if self.repo == 'opflex' else 'build-and-publish']
        guards = [s['run'] for s in job['steps'] if 'run' in s and
                  (s['name'] == 'Derive release identifiers from tag' or
                   any(marker in s['run'] for marker in ['Trigger tag is the plain', 'tagged_commit=', 'git cat-file -t']))]
        self.assertTrue(guards)
        with tempfile.TemporaryDirectory() as directory:
            fakegit = Path(directory) / 'git'
            fakegit.write_text('''#!/bin/bash
case "$1" in
 fetch) exit 0 ;;
 cat-file) printf '%s\\n' "${FIXTURE_TAG_TYPE:-tag}" ;;
 merge-base)
  [[ "$2" == --is-ancestor && "$3" == "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" && "$4" == "$FIXTURE_SOURCE" &&
     "${FIXTURE_ANCESTOR:-false}" == true ]] ;;
 rev-parse)
  case "$2" in
   HEAD) printf '%s\\n' "${FIXTURE_HEAD:-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}" ;;
   refs/remotes/*) printf '%s\\n' "${FIXTURE_SOURCE:-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}" ;;
   *) printf '%s\\n' aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;;
  esac ;;
 *) echo "Unexpected git operation: $*" >&2; exit 99 ;;
esac
''')
            fakegit.chmod(0o755)
            for tag, kind, head, source, attempt, ancestor, expected in [
                ('6.1.1.8', 'tag', 'a'*40, 'a'*40, '1', 'false', True),
                ('6.1.1.8rc1', 'tag', 'a'*40, 'a'*40, '1', 'false', True),
                ('6.1.1.8.post12', 'tag', 'a'*40, 'a'*40, '1', 'false', True),
                ('6.1.1.8rc01', 'tag', 'a'*40, 'a'*40, '1', 'false', False),
                ('6.1.1.8.post0', 'tag', 'a'*40, 'a'*40, '1', 'false', False),
                ('bad', 'tag', 'a'*40, 'a'*40, '1', 'false', False),
                ('6.1.1.8-opflex-build-base', 'tag', 'a'*40, 'a'*40, '1', 'false', False),
                ('6.1.1.8', 'commit', 'a'*40, 'a'*40, '1', 'false', False),
                ('6.1.1.8', 'tag', 'b'*40, 'a'*40, '2', 'false', False),
                ('6.1.1.8', 'tag', 'a'*40, 'b'*40, '1', 'true', False),
                ('6.1.1.8', 'tag', 'a'*40, 'b'*40, '2', 'false', False),
                ('6.1.1.8', 'tag', 'a'*40, 'b'*40, '2', 'true', True),
                ('6.1.1.8', 'tag', 'a'*40, 'b'*40, 'invalid', 'true', False),
            ]:
                env = {**os.environ, 'PATH': directory + os.pathsep + os.environ['PATH'], 'GITHUB_REF_NAME': tag,
                       'UPSTREAM_ID': '81c2369', 'SKIP_CICD_STATUS': 'false', 'SOURCE_BRANCH': 'fixture-branch',
                       'SAFE_TAG': tag, 'GITHUB_ENV': directory + '/env', 'GITHUB_OUTPUT': directory + '/out',
                       'GITHUB_RUN_NUMBER': '123', 'GITHUB_REPOSITORY': f'noironetworks/{self.repo}',
                       'GITHUB_SERVER_URL': 'https://github.com', 'GITHUB_RUN_ID': '123', 'RUNNER_TEMP': directory,
                       'GITHUB_RUN_ATTEMPT': attempt, 'FIXTURE_ANCESTOR': ancestor,
                       'FIXTURE_TAG_TYPE': kind, 'FIXTURE_HEAD': head, 'FIXTURE_SOURCE': source}
                result = subprocess.run(['bash', '-c', '\n'.join(guards)], env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode == 0, expected, f'{tag}/{kind}/{head}/{source}: {result.stdout} {result.stderr}')

    def test_advanced_branch_retry_requires_the_pinned_signed_production_source(self):
        steps = self.workflow['jobs']['build-and-publish']['steps']
        verify = next(step for step in steps if step['name'].startswith('Verify signed production source'))
        self.assertEqual(verify['if'], "env.SOURCE_AT_HEAD == 'false'")
        self.assertLess(steps.index(verify), next(i for i, step in enumerate(steps)
                                                 if step['name'] == 'Build acc-provision package inputs'))
        checkout = next(step for step in steps if step['name'] == 'Check out tagged source')
        self.assertEqual(checkout['with']['fetch-depth'], 0)
        with tempfile.TemporaryDirectory() as directory:
            verifier = Path(directory) / 'python3'
            verifier.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$CALL_LOG"\nexit "$VERIFY_RESULT"\n')
            verifier.chmod(0o755)
            log = Path(directory) / 'args'
            for index, signature, expected in [('testpypi', 0, False), ('pypi', 1, False), ('pypi', 0, True)]:
                with self.subTest(index=index, signature=signature):
                    if log.exists():
                        log.unlink()
                    env = {**os.environ, 'PATH': directory + os.pathsep + os.environ['PATH'],
                           'PYPI_TARGET': index, 'CALL_LOG': str(log), 'VERIFY_RESULT': str(signature),
                           'CICD_DIR': directory, 'SAFE_TAG': '6.1.2.1rc1', 'PUBLICKEYFILE': 'ci/key.asc',
                           'TRAVIS_COMMIT': 'a'*40, 'TAG_OBJECT': 'b'*40, 'RUNNER_TEMP': directory}
                    result = subprocess.run(['bash', '-c', verify['run']], env=env, capture_output=True, text=True)
                    self.assertEqual(result.returncode == 0, expected)
                    if index == 'testpypi':
                        self.assertFalse(log.exists())
                    else:
                        args = log.read_text().splitlines()
                        self.assertIn('verify-tag', args)
                        self.assertEqual(args[args.index('--expected-source-sha') + 1], 'a'*40)
                        self.assertEqual(args[args.index('--expected-tag-object') + 1], 'b'*40)

if __name__ == '__main__':
    unittest.main()
