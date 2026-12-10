"""Exercise workflow conditions and source guards in isolated fixtures."""

# Run with: python3 -m unittest discover -s tests/ci -v
# Requires PyYAML. Fixtures mock Git, Docker and external services.
import ast
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[2]
TOKEN = re.compile(r"'(?:[^']|'')*'|[A-Za-z_][\w-]*(?:\.[\w-]+)+|&&|\|\||!(?!=)|\btrue\b|\bfalse\b")


def evaluate(expression, context):
    """Small fail-closed evaluator for this workflow's boolean Actions expressions."""
    def resolve(path):
        value = context
        for part in path.split('.'):
            if not isinstance(value, dict):
                return ''
            value = value.get(part, '')
        return value
    def translate(match):
        token = match[0]
        if token.startswith("'"):
            return token
        return {'&&': ' and ', '||': ' or ', '!': ' not ', 'true': 'True', 'false': 'False'}.get(token, f'resolve({token!r})')
    expression = str(expression).strip().removeprefix('${{').removesuffix('}}').strip()
    translated = TOKEN.sub(translate, expression)
    tree = ast.parse(translated.strip(), mode='eval')
    functions = {
        'resolve': resolve, 'startsWith': lambda text, prefix: text.startswith(prefix),
        'success': lambda: context.get('_success', True), 'always': lambda: True,
        'cancelled': lambda: context.get('_cancelled', False),
    }
    allowed = (ast.Expression, ast.BoolOp, ast.UnaryOp, ast.Compare, ast.Call, ast.Name,
               ast.Load, ast.Constant, ast.And, ast.Or, ast.Not, ast.Eq, ast.NotEq)
    for node in ast.walk(tree):
        if not isinstance(node, allowed):
            raise AssertionError(f'Unsupported workflow condition: {ast.dump(node)}')
        if isinstance(node, ast.Name) and node.id not in functions:
            raise AssertionError(f'Unsupported workflow function: {node.id}')

    return bool(workflow_value(tree.body, functions))


def workflow_value(node, functions):
    """Interpret a node from the validated workflow expression."""
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
        return functions[node.func.id](*(workflow_value(argument, functions) for argument in node.args))
    if isinstance(node, ast.BoolOp):
        stop_on = isinstance(node.op, ast.Or)
        for operand in node.values[:-1]:
            result = workflow_value(operand, functions)
            if bool(result) == stop_on:
                return result
        return workflow_value(node.values[-1], functions)
    if isinstance(node, ast.UnaryOp):
        return not workflow_value(node.operand, functions)
    if isinstance(node, ast.Compare):
        return compare_workflow_values(node, functions)
    raise AssertionError(f'Unsupported workflow condition: {ast.dump(node)}')


def compare_workflow_values(node, functions):
    """Compare successive operands until the first comparison fails."""
    left = workflow_value(node.left, functions)
    for operation, comparator in zip(node.ops, node.comparators):
        right = workflow_value(comparator, functions)
        if (left == right) != isinstance(operation, ast.Eq):
            return False
        left = right
    return True


class WorkflowPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.travis = yaml.safe_load((ROOT / '.travis.yml').read_text())
        files = [p for p in (ROOT / '.github/workflows').glob('*') if p.name in {
            'opflex-images.yml', 'aci-containers-images.yml', 'acc-provision-tag-publish.yml'}]
        cls.workflow = yaml.safe_load(files[0].read_text()) if files else None
        cls.workflow_text = files[0].read_text() if files else ''
        cls.repo = ('opflex' if 'OpFlex' in cls.workflow_text else 'aci-containers' if 'aci-containers CI' in cls.workflow_text else 'acc-provision')

    def context(self, event='push', ref='refs/heads/topic', canonical=True, deleted=False):
        return {'github': {'event_name': event, 'ref': ref,
                'repository': f'noironetworks/{self.repo}' if canonical else f'fork/{self.repo}',
                'event': {'deleted': deleted}}, 'needs': {}}

    def selected(self, job, context):
        # Actions adds success() unless an explicit status function appears.
        needs = job.get('needs', [])
        if isinstance(needs, str):
            needs = [needs]
        prerequisites = all(context.get('needs', {}).get(n, {}).get('result') == 'success' for n in needs)
        return prerequisites and evaluate(job.get('if', 'success()'), context)

    def test_travis_is_unconditionally_retired(self):
        self.assertEqual(self.travis['if'], 'false')
        for provider in ['gha', 'travis', '', 'unexpected']:
            self.assertFalse(evaluate(self.travis['if'], {'env': {'CI_PROVIDER': provider}}))

    def test_condition_evaluator_rejects_unknown_functions_and_preserves_short_circuiting(self):
        with self.assertRaisesRegex(AssertionError, 'Unsupported workflow function'):
            evaluate('true || unknown()', {})
        self.assertTrue(evaluate("true || startsWith(false, 'tag')", {}))

    def test_provider_selector_and_retagger_removed(self):
        self.assertNotIn('select-ci-provider', self.workflow_text)
        self.assertFalse((ROOT / '.github/workflows/push-git-tag.yaml').exists())

    def test_unit_test_event_matrix_has_no_secrets(self):
        if not self.workflow:
            return
        job_id = 'run-unit-tests' if self.repo == 'acc-provision' else 'unit-tests'
        unit = self.workflow['jobs'][job_id]
        self.assertEqual(unit['name'], {'acc-provision': 'Lint and unit tests', 'opflex': 'OpFlex unit tests', 'aci-containers': 'aci-containers unit tests'}[self.repo])
        self.assertNotIn('secrets.', str(unit))
        for event, ref, canonical, deleted, expected in [
            ('pull_request', 'refs/pull/3/merge', True, False, True),
            ('pull_request', 'refs/pull/3/merge', False, False, True),
            ('push', 'refs/heads/topic', True, False, True),
            ('push', 'refs/heads/topic', False, False, True),
            ('push', 'refs/heads/topic', True, True, False),
            ('push', 'refs/tags/6.1.1.8', True, False, False),
        ]:
            with self.subTest(event=event, ref=ref, canonical=canonical, deleted=deleted):
                self.assertEqual(self.selected(unit, self.context(event, ref, canonical, deleted)), expected)

    def test_publish_event_and_dependency_matrix(self):
        if not self.workflow:
            return
        jobs = self.workflow['jobs']
        entry = jobs['validate-source' if self.repo == 'opflex' else 'build-and-publish']
        for event, ref, canonical, deleted, expected in [
            ('push', 'refs/tags/6.1.1.8', True, False, True),
            ('push', 'refs/tags/6.1.1.8', False, False, False),
            ('push', 'refs/tags/6.1.1.8', True, True, False),
            ('push', 'refs/heads/topic', True, False, False),
            ('pull_request', 'refs/pull/3/merge', True, False, False),
        ]:
            self.assertEqual(self.selected(entry, self.context(event, ref, canonical, deleted)), expected)
        if self.repo == 'opflex':
            ctx = self.context(ref='refs/tags/6.1.1.8')
            for source, base, expected in [('success', 'success', True), ('failure', 'success', False), ('success', 'failure', False), ('success', 'skipped', False)]:
                ctx['needs'] = {'validate-source': {'result': source}, 'build-base': {'result': base}}
                self.assertEqual(self.selected(jobs['build-runtime'], ctx), expected)

    def test_release_not_cancelled_and_tests_cancelled(self):
        if not self.workflow:
            return
        if self.repo == 'acc-provision':
            self.assertTrue(self.workflow['jobs']['run-unit-tests']['concurrency']['cancel-in-progress'])
            self.assertFalse(self.workflow['jobs']['build-and-publish']['concurrency']['cancel-in-progress'])
        else:
            policy = self.workflow['concurrency']['cancel-in-progress']
            self.assertTrue(evaluate(policy, self.context()))
            self.assertFalse(evaluate(policy, self.context(ref='refs/tags/6.1.1.8')))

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

    def test_acc_status_runs_only_on_eligible_production_upload_failure(self):
        status = self.workflow['jobs']['publish-status']
        condition = ' '.join(status['if'].split())
        self.assertEqual(status['concurrency']['queue'], 'max')
        self.assertNotIn('cancel-in-progress', status['concurrency'])
        for build, upload, eligible, package_only, cancelled, expected in [
            ('success', 'success', '', 'false', False, True),
            ('success', 'success', '', 'true', False, True),
            ('success', 'failure', 'true', 'false', False, True),
            ('success', 'failure', 'true', 'true', False, False),
            ('success', 'failure', '', 'false', False, False),
            ('failure', 'skipped', '', 'false', False, False),
            ('success', 'failure', 'true', 'false', True, False),
        ]:
            with self.subTest(build=build, upload=upload, eligible=eligible, package_only=package_only, cancelled=cancelled):
                context = {'_cancelled': cancelled, 'needs': {
                    'build-and-publish': {'result': build, 'outputs': {'package-only': package_only}},
                    'upload-package': {'result': upload, 'outputs': {'refresh-eligible': eligible}},
                }}
                self.assertIs(evaluate(condition, context), expected)
        upload = self.workflow['jobs']['upload-package']
        step = next(step for step in upload['steps'] if step.get('id') == 'production-upload')
        self.assertNotIn('continue-on-error', step)
        with tempfile.TemporaryDirectory() as directory:
            script = Path(directory) / 'python3'
            script.write_text('#!/bin/sh\nexit "$FIXTURE_UPLOAD_RESULT"\n')
            script.chmod(0o700)
            output = Path(directory) / 'outputs'
            for rc, package_only in [(0, 'false'), (1, 'false'), (3, 'false'), (3, 'true')]:
                with self.subTest(rc=rc, package_only=package_only):
                    output.write_text('')
                    env = {**os.environ, 'PATH': directory + os.pathsep + os.environ['PATH'],
                           'FIXTURE_UPLOAD_RESULT': str(rc), 'GITHUB_OUTPUT': str(output),
                           'CICD_DIR': directory, 'PACKAGE_ARTIFACT': 'fixture.tar.gz',
                           'PACKAGE_ONLY': package_only}
                    result = subprocess.run(['bash', '-c', step['run']], env=env, capture_output=True)
                    self.assertEqual(result.returncode, rc)
                    expected = 'refresh-eligible=true\n' if rc == 3 and package_only == 'false' else ''
                    self.assertEqual(output.read_text(), expected)


if __name__ == '__main__':
    unittest.main()
