"""Tests of check-application-start.py, with a stand-in for the service and for the container engine."""

import argparse
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('check_application_start', HERE / 'check-application-start.py')
start = importlib.util.module_from_spec(spec)
spec.loader.exec_module(start)

DIGEST = '@sha256:' + 'a' * 64
ROLES = 'CREATE ROLE "shop_owner" NOLOGIN;\nCREATE ROLE "shop_runtime" NOLOGIN;\n'
FAILURE = '{"event.name":"service.failed","attributes":{"stego.stage":"%s"}}'

# The stand-in of the service: it saves its environment, and fails at the argument that the file fail names.
SERVICE = '''#!%s
import json, os, sys
from pathlib import Path
folder = Path(%r)
key = os.environ.get('STEGO_SPICEDB_KEY_FILE')
(folder / ('run-' + sys.argv[1])).write_text(json.dumps({'environment': {k: v for k, v in os.environ.items() if k != 'LC_CTYPE'},
    'arguments': sys.argv[1:], 'folder': os.listdir('.'), 'key': Path(key).read_text() if key else ''}))
if (folder / 'fail').exists() and (folder / 'fail').read_text() == sys.argv[1]:
    print('{"event.name":"telemetry.runtime.started"}', file=sys.stderr)
    print(%r %% sys.argv[1], file=sys.stderr)
    sys.exit(1)
'''

# The stand-in of the container engine: it saves its arguments, its standard input and the variables that --env names.
ENGINE = '''#!%s
import json, os, sys
from pathlib import Path
arguments = sys.argv[1:]
text = sys.stdin.read() if '--interactive' in arguments else ''
passed = {arguments[i + 1]: os.environ[arguments[i + 1]] for i, a in enumerate(arguments) if a == '--env'}
with (Path(%r) / 'engine').open('a') as log:
    log.write(json.dumps({'arguments': arguments, 'text': text, 'environment': passed}) + '\\n')
if arguments[0] == 'port':
    print('127.0.0.1:40123')
'''


class ApplicationStart(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        for name, text in [('service', SERVICE % (sys.executable, folder.name, FAILURE)), ('docker', ENGINE % (sys.executable, folder.name))]:
            path = self.folder / name
            path.write_text(text)
            path.chmod(stat.S_IRWXU)
        roles = self.folder / 'project' / 'out' / 'internal' / 'tenancy' / 'migrations' / 'roles.sql'
        roles.parent.mkdir(parents=True)
        roles.write_text(ROLES)

    def check(self, *more):
        argv = ['check-application-start.py', '--application', str(self.folder / 'service'), '--project', str(self.folder / 'project'),
                '--postgres', 'postgres' + DIGEST, '--spicedb', 'authzed/spicedb:v1.57.1' + DIGEST, *more]
        environment = {'PATH': str(self.folder) + os.pathsep + os.environ['PATH'], 'DATABASE_URL': 'postgres://secret-of-the-host'}
        output, errors = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, 'argv', argv), mock.patch.dict(os.environ, environment), \
                contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status = start.main()
        return status, output.getvalue(), errors.getvalue()

    def engine(self):
        path = self.folder / 'engine'
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def test_steps(self):
        with self.subTest('ST-DLV-UC03-R02-T05 The check runs with an empty environment, and the migration job with the settings of the new servers only'):
            status, output, errors = self.check()
            self.assertEqual((status, errors), (0, ''), output)
            run = json.loads((self.folder / 'run-check').read_text())
            self.assertEqual((run['environment'], run['arguments'], run['folder']), ({}, ['check'], []))
            migration = json.loads((self.folder / 'run-migrate').read_text())
            self.assertEqual(sorted(migration['environment']), ['STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK', 'STEGO_MIGRATION_DATABASE_URL',
                             'STEGO_SPICEDB_ENDPOINT', 'STEGO_SPICEDB_INSECURE_LOOPBACK', 'STEGO_SPICEDB_KEY_FILE'])
            self.assertRegex(migration['environment']['STEGO_MIGRATION_DATABASE_URL'], r'^postgres://shop_owner:[0-9a-f]{48}@127\.0\.0\.1:40123/service\?sslmode=disable$')
        calls = self.engine()
        with self.subTest('ST-DLV-UC03-R02-T06 Each server listens on the loopback address only, has a password of the run that no argument holds, and is removed at the end'):
            runs = [call for call in calls if call['arguments'][0] == 'run']
            self.assertEqual(len(runs), 2)
            values = [migration['key'], migration['environment']['STEGO_MIGRATION_DATABASE_URL'].split(':')[2].split('@')[0]]
            for run in runs:
                publish = run['arguments'][run['arguments'].index('--publish') + 1]
                self.assertRegex(publish, r'^127\.0\.0\.1::\d+$')
                values += [value for value in run['environment'].values() if value != 'memory']
            self.assertEqual(len([value for value in values if len(value) == 48]), 4, values)
            for call in calls:
                for value in values:
                    self.assertNotIn(value, ' '.join(call['arguments']))
            names = [run['arguments'][run['arguments'].index('--name') + 1] for run in runs]
            self.assertEqual([call['arguments'][-1] for call in calls if call['arguments'][0] == 'rm'], names)
            self.assertTrue(any(ROLES in call['text'] and 'ALTER ROLE "shop_owner" LOGIN PASSWORD' in call['text'] for call in calls))

    def test_refusals(self):
        with self.subTest('ST-DLV-UC03-R02-T07 A refused start check ends the script with the failure record and starts no server'):
            (self.folder / 'fail').write_text('check')
            status, output, errors = self.check()
            self.assertEqual((status, output), (1, ''))
            self.assertEqual(errors, 'error: the service with the argument check ended with the status 1:\n' + FAILURE % 'check' + '\n')
            self.assertEqual(self.engine(), [])
        with self.subTest('ST-DLV-UC03-R02-T08 A refused migration job ends the script with the failure record and removes the servers'):
            (self.folder / 'fail').write_text('migrate')
            status, output, errors = self.check()
            self.assertEqual((status, output), (1, 'The start check of the service passed.\n'))
            self.assertIn(FAILURE % 'migrate', errors)
            self.assertEqual(len([call for call in self.engine() if call['arguments'][0] == 'rm']), 2)
        with self.subTest('ST-DLV-UC03-R02-T09 An image with no digest is refused'):
            for image in ['postgres:18', 'postgres@sha256:abc', '--privileged' + DIGEST, 'postgres' + DIGEST + ' x']:
                with self.assertRaises(argparse.ArgumentTypeError):
                    start.pinned(image)


if __name__ == '__main__':
    unittest.main()
