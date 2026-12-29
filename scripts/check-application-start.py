#!/usr/bin/env python3
"""Check that a built service starts: its start check, then its migration job on a new empty database.

Usage: check-application-start.py --application <file> --project <folder> --postgres <image>@sha256:<digest>
       [--spicedb <image>@sha256:<digest>] [--engine <docker or podman>]

The script runs the executable of the service with the argument check, with an empty environment: a service whose
declaration stops it at its start ends there (service.Check of the runtime library). It then starts a PostgreSQL
container, and a SpiceDB container for a service with an authorization schema, makes the roles of the service from the
role migration of the project, <out>/internal/tenancy/migrations/roles.sql, and runs the migration job as the owner
role: a schema that PostgreSQL or SpiceDB refuses ends there. The two servers are new and empty, each password is made
for the run and leaves with it, each container listens on 127.0.0.1 only, and the script removes both at its end.

The exit status is 0 when both steps pass. Otherwise it is 1, and the failure record of the service is on the error
output: its stage, its fault, its object and its remedy.
"""

import argparse
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time

IMAGE = re.compile(r'[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}')
OWNER = re.compile(r'CREATE ROLE "([a-z][a-z0-9_]*_owner)"')
CHECK_SECONDS = 60
SERVER_SECONDS = 90
MIGRATION_SECONDS = 300


class Refused(Exception):
    """A step that the service or a server refused."""


def pinned(image):
    """Take an image reference only when its digest pins it."""
    if not IMAGE.fullmatch(image):
        raise argparse.ArgumentTypeError('the image %r is not pinned by a sha256 digest' % image)
    return image


def service(application, argument, environment, seconds):
    """Run the executable with one argument and only the given environment."""
    with tempfile.TemporaryDirectory(prefix='stego-start-') as folder:
        try:
            result = subprocess.run([str(application), argument], cwd=folder, env=environment, stdin=subprocess.DEVNULL,
                                    capture_output=True, timeout=seconds)
        except subprocess.TimeoutExpired:
            raise Refused('the service with the argument %s did not end in %d s' % (argument, seconds)) from None
    if result.returncode != 0:
        lines = result.stderr.decode(errors='replace').splitlines()
        records = [line for line in lines if '"service.failed"' in line] or lines[:20]
        raise Refused('the service with the argument %s ended with the status %d:\n%s'
                      % (argument, result.returncode, '\n'.join(records)))


class Servers:
    """The containers of one run. They leave when the block ends."""

    def __init__(self, engine):
        self.engine, self.names = engine, []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        for name in self.names:
            subprocess.run([self.engine, 'rm', '--force', '--volumes', name], capture_output=True, timeout=60)

    def run(self, *arguments, environment=None, text=None):
        """Run the engine. A secret goes through the environment or the standard input, never through an argument."""
        result = subprocess.run([self.engine, *arguments], env={**os.environ, **(environment or {})}, input=text,
                                capture_output=True, text=True, timeout=SERVER_SECONDS * 2)
        if result.returncode != 0:
            raise Refused('%s %s: %s' % (self.engine, arguments[0], result.stderr.strip()[-2000:]))
        return result.stdout

    def start(self, kind, image, port, environment, options=(), arguments=()):
        """Start one container and give its name and the port of 127.0.0.1 that reaches it."""
        name = 'stego-start-%s-%s' % (kind, secrets.token_hex(6))
        self.names.append(name)
        self.run('run', '--detach', '--name', name, '--security-opt', 'no-new-privileges', '--memory', '512m',
                 '--pids-limit', '512', '--publish', '127.0.0.1::%d' % port, *options,
                 *[part for key in environment for part in ('--env', key)], image, *arguments, environment=environment)
        published = self.run('port', name, '%d/tcp' % port).splitlines()[0].rpartition(':')[2]
        return name, int(published)

    def wait(self, name, *probe):
        """Wait until the probe, run in the container, succeeds."""
        limit = time.monotonic() + SERVER_SECONDS
        while subprocess.run([self.engine, 'exec', name, *probe], capture_output=True, timeout=60).returncode != 0:
            if time.monotonic() > limit:
                raise Refused('the container %s was not ready in %d s' % (name, SERVER_SECONDS))
            time.sleep(0.5)


def migrate(options, roles):
    """Run the migration job on a new empty PostgreSQL server, with a new empty SpiceDB server when one is selected."""
    owner = OWNER.search(roles)
    if not owner:
        raise Refused('the role migration of the project makes no owner role')
    password, key = secrets.token_hex(24), secrets.token_hex(24)
    with Servers(options.engine) as servers, tempfile.TemporaryDirectory(prefix='stego-start-keys-') as folder:
        name, port = servers.start('postgres', options.postgres, 5432, {'POSTGRES_PASSWORD': secrets.token_hex(24)})
        settings = {'STEGO_MIGRATION_DATABASE_URL': 'postgres://%s:%s@127.0.0.1:%d/service?sslmode=disable' % (owner[1], password, port),
                    'STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK': '1'}
        if options.spicedb:
            spicedb, spicedb_port = servers.start(
                'spicedb', options.spicedb, 50051, {'SPICEDB_GRPC_PRESHARED_KEY': key, 'SPICEDB_DATASTORE_ENGINE': 'memory'},
                options=('--user', '65532:65532', '--cap-drop', 'ALL'), arguments=('serve',))
            path = Path(folder) / 'spicedb.key'
            path.touch(mode=0o600)
            path.write_text(key)
            settings.update({'STEGO_SPICEDB_ENDPOINT': '127.0.0.1:%d' % spicedb_port, 'STEGO_SPICEDB_KEY_FILE': str(path),
                             'STEGO_SPICEDB_INSECURE_LOOPBACK': '1'})
            servers.wait(spicedb, 'grpc_health_probe', '-addr=127.0.0.1:50051')
        # The server of the first start of the image listens on its socket only, so the probe asks for the address.
        servers.wait(name, 'pg_isready', '--host=127.0.0.1', '--username=postgres')
        psql = ['exec', '--interactive', name, 'psql', '--username=postgres', '--no-psqlrc', '--quiet', '--set=ON_ERROR_STOP=1']
        servers.run(*psql, text='CREATE DATABASE service;\n')
        servers.run(*psql, '--dbname=service', text=roles + '\nALTER ROLE "%s" LOGIN PASSWORD \'%s\';\n' % (owner[1], password))
        service(options.application, 'migrate', settings, MIGRATION_SECONDS)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--application', type=Path, required=True)
    parser.add_argument('--project', type=Path, required=True)
    parser.add_argument('--out', default='out')
    parser.add_argument('--postgres', type=pinned, required=True)
    parser.add_argument('--spicedb', type=pinned)
    parser.add_argument('--engine', choices=['docker', 'podman'], default='docker')
    options = parser.parse_args()
    options.application = options.application.resolve()
    try:
        service(options.application, 'check', {}, CHECK_SECONDS)
        print('The start check of the service passed.')
        migrate(options, (options.project / options.out / 'internal' / 'tenancy' / 'migrations' / 'roles.sql').read_text())
        print('The migration job of the service passed on a new empty database.')
    except (Refused, OSError, subprocess.SubprocessError) as error:
        print('error: %s' % error, file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
