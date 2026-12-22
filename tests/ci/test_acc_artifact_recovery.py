"""Evaluate actual workflow expressions with cached producer outputs across reruns."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
import yaml

ROOT=Path(__file__).resolve().parents[2]


def render(text, context):
    def resolve(path):
        value=context
        for key in path.strip().split('.'):
            value=value[key]
        return str(value)
    def expression(match):
        value=match.group(1).strip()
        formatted=re.fullmatch(r"format\('([^']*)',\s*(.*?)\)",value)
        if formatted:
            return formatted.group(1).format(*(resolve(arg) for arg in formatted.group(2).split(',')))
        return resolve(value)
    return re.sub(r'\$\{\{(.*?)\}\}',expression,text)


class AccArtifactRecovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jobs=yaml.safe_load((ROOT/'.github/workflows/acc-provision-tag-publish.yml').read_text())['jobs']

    def context(self, attempt, needs=None):
        return {'github': {'run_id': '7654321', 'run_attempt': str(attempt)},
                'needs': needs or {}, 'steps': {}}

    def producer_context(self, job, attempt, needs=None):
        context = self.context(attempt, needs)
        step_id = {'build-and-publish': 'artifact-identity', 'upload-package': 'receipt-identity'}[job]
        step = next(step for step in self.jobs[job]['steps'] if step.get('id') == step_id)
        context['steps'][step_id] = {'outputs': self.run_outputs(step['run'], {
            'GITHUB_RUN_ID': context['github']['run_id'],
            'GITHUB_RUN_ATTEMPT': context['github']['run_attempt'],
        })}
        return context

    def run_outputs(self, script, overrides):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'outputs'
            env = {**os.environ, 'GITHUB_OUTPUT': str(output),
                   'GITHUB_ENV': str(Path(directory) / 'env'), **overrides}
            subprocess.run(['bash', '-c', script], env=env, check=True, capture_output=True, text=True)
            return dict(line.split('=', 1) for line in output.read_text().splitlines())

    def outputs(self,job,context):
        return {key:render(value,context) for key,value in self.jobs[job]['outputs'].items()
                if key in ('package-artifact','evidence-run-attempt','receipt-artifact')}

    def step(self,job,name):
        return next(step for step in self.jobs[job]['steps'] if step['name']==name)

    def test_failed_upload_rerun_downloads_original_package_bytes_from_cached_build_outputs(self):
        build_context = self.producer_context('build-and-publish', 1)
        build = self.outputs('build-and-publish', build_context)
        name=render(self.step('build-and-publish','Upload workflow artifacts')['with']['name'],build_context)
        self.assertEqual(name,build['package-artifact'])
        original=b'original retained package bytes from build attempt 1'
        artifact_store={name:{'package':original,'bundle_attempt':'1'}}
        upload_context = self.producer_context('upload-package', 2, {'build-and-publish': {'outputs': build}})
        download=self.step('upload-package','Download prepared package and evidence')
        retained=artifact_store[render(download['with']['name'],upload_context)]
        self.assertEqual(retained['package'],original)
        self.assertEqual(hashlib.sha256(retained['package']).hexdigest(),hashlib.sha256(original).hexdigest())
        self.assertNotIn('setup.py',str(self.jobs['upload-package']))
        self.assertEqual(self.outputs('upload-package',upload_context)['receipt-artifact'],'acc-provision-upload-7654321-2')

    def test_status_only_rerun_uses_original_build_attempt_and_successful_upload_receipt(self):
        build = self.outputs('build-and-publish', self.producer_context('build-and-publish', 1))
        upload = self.outputs('upload-package', self.producer_context('upload-package', 2))
        artifacts={build['package-artifact']:{'manifest':{'run':{'attempt':'1'}}},
                   upload['receipt-artifact']:{'verified':True,'package_sha256':'a'*64}}
        status_context=self.context(3,{'build-and-publish':{'outputs':build},'upload-package':{'outputs':upload}})
        bundle_name=render(self.step('publish-status','Download original status preparation')['with']['name'],status_context)
        receipt_name=render(self.step('publish-status','Download verified upload receipt')['with']['name'],status_context)
        self.assertEqual(artifacts[bundle_name]['manifest']['run']['attempt'],'1')
        self.assertTrue(artifacts[receipt_name]['verified'])
        expected_attempt=render(self.jobs['publish-status']['env']['EVIDENCE_RUN_ATTEMPT'],status_context)
        self.assertEqual(expected_attempt,'1')
        publish=self.step('publish-status','Publish prepared package status')['run']
        self.assertIn('--expected-run-attempt "${EVIDENCE_RUN_ATTEMPT}"',publish)
        self.assertNotIn('--expected-run-attempt "${GITHUB_RUN_ATTEMPT}"',publish)
        self.assertNotIn('release_policy.py" upload',str(self.jobs['publish-status']))

    def test_new_producer_attempt_gets_distinct_immutable_artifact_names(self):
        for job,key in [('build-and-publish','package-artifact'),('upload-package','receipt-artifact')]:
            first = self.outputs(job, self.producer_context(job, 1))[key]
            second = self.outputs(job, self.producer_context(job, 2))[key]
            self.assertNotEqual(first,second)
        for job in ('build-and-publish','upload-package'):
            for step in self.jobs[job]['steps']:
                if step.get('uses','').startswith('actions/upload-artifact@'):
                    self.assertFalse(step.get('with',{}).get('overwrite',False))

    def test_status_rerun_uses_captured_tag_and_upstream_id(self):
        release = self.step('build-and-publish', 'Derive release identifiers from tag')
        build_context = self.context(1)
        build_context['steps']['release'] = {'outputs': self.run_outputs(release['run'], {
            'GITHUB_REF_NAME': '6.1.2.1rc2',
            'UPSTREAM_ID': '81c2369',
        })}
        build = {key: render(self.jobs['build-and-publish']['outputs'][key], build_context)
                 for key in ('trigger-tag', 'upstream-id')}
        retry_context = self.context(3, {'build-and-publish': {'outputs': build}})
        retry_context['github']['ref_name'] = '6.1.2.2'
        retry_context['vars'] = {'UPSTREAM_ID': 'cafebabe'}
        status_env = self.jobs['publish-status']['env']
        self.assertEqual(render(status_env['TRIGGER_TAG'], retry_context), '6.1.2.1rc2')
        self.assertEqual(render(status_env['UPSTREAM_ID'], retry_context), '81c2369')

    def test_refresh_uses_original_signed_approval_without_preparing_package_bytes(self):
        download = self.step('publish-status', 'Download original status preparation')
        self.assertNotIn('if', download)
        self.assertEqual(download['with']['name'], "${{ needs.build-and-publish.outputs.package-artifact }}")
        refresh = self.step('publish-status', 'Verify tag and prepare image-only status without publication credentials')
        self.assertNotIn('env', refresh)
        self.assertIn('release_policy.py" verify-tag', refresh['run'])
        self.assertIn('--expected-tag-object', refresh['run'])
        self.assertIn('ci_evidence.py" prepare-image-refresh', refresh['run'])
        self.assertIn('--authorization ci-artifacts/authorization.json', refresh['run'])
        self.assertNotIn('--artifact', refresh['run'])
        self.assertIn('--run-attempt "${GITHUB_RUN_ATTEMPT}"', refresh['run'])

    def test_post_status_with_no_upload_receipt_stops_before_loading_images(self):
        route = self.step('publish-status', 'Select package status or independent image refresh')
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(['bash', '-c', route['run']], cwd=directory, text=True, capture_output=True,
                                    env={**os.environ, 'UPLOAD_RESULT': 'failure', 'PACKAGE_ONLY': 'true'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('requires its verified upload receipt', result.stdout)

    def test_status_publisher_uses_attempt_that_prepared_its_bundle(self):
        publish = self.step('publish-status', 'Publish prepared package status')['run']
        with tempfile.TemporaryDirectory() as directory:
            python = Path(directory) / 'python3'
            python.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            python.chmod(0o700)
            for kind, attempt in [('package', '1'), ('image-refresh', '2')]:
                with self.subTest(kind=kind):
                    env = {**os.environ, 'PATH': directory + os.pathsep + os.environ['PATH'],
                           'STATUS_KIND': kind, 'EVIDENCE_RUN_ATTEMPT': '1', 'GITHUB_RUN_ATTEMPT': '2',
                           'TAG_OBJECT': 'fixture', 'CICD_DIR': directory, 'RELEASE_TAG': '6.1.2.1',
                           'EXPECTED_STATUS_STREAM': '6.1.2.1', 'GITHUB_REPOSITORY': 'noironetworks/acc-provision',
                           'TRAVIS_COMMIT': 'fixture', 'CICD_COMMIT': 'fixture', 'GITHUB_RUN_ID': '7',
                           'EXPECTED_STATUS_IMAGES': 'fixture'}
                    result = subprocess.run(['bash', '-c', publish], env=env, text=True, capture_output=True, check=True)
                    args = result.stdout.splitlines()
                    self.assertEqual(args[args.index('--expected-run-attempt') + 1], attempt)
                    if kind == 'image-refresh':
                        self.assertEqual(args[args.index('--authorization') + 1], 'ci-artifacts/authorization.json')
                        self.assertNotIn('--receipt', args)
                    else:
                        self.assertNotIn('--authorization', args)
                        self.assertIn('--receipt', args)

if __name__=='__main__':unittest.main()
