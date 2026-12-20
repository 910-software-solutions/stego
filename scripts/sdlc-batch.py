#!/usr/bin/env python3
"""Run all the checks of HEAD on one Linux CI host (ST-ASR-UC02-R13).

  taskset -c 0-7 /usr/bin/python3 -I scripts/sdlc-batch.py --base origin/main --out /runs/new

Use a dedicated host with local Docker, Chrome or Chromium, the batch tools and a
persistent STEGO_TEST_RUNS.
The output folder must be new. It keeps the source, logs, results and times. TMPDIR holds
only temporary files. Use a fast volume for it and a trusted Go build cache for GOCACHE.
This run includes work-item-ids. It cannot sign a result or authorize a merge.
"""

import argparse
import concurrent.futures
import contextlib
import json
import os
from pathlib import Path
import re
import runpy
import secrets
import shlex
import shutil
import subprocess
import sys
import time

import yaml


# This order starts the long checks first. The settings alone select the checks.
FIRST = """go-test-compiler-wiring
go-test-assure go-test-generators go-test-stego-qualification go-test-compiler
go-test-stego-scaffold python-tests
go-test-stego-build go-test-stego-artifacts examples go-test-core
go-test-assure-local postgres-provisioning vet build""".split()


def plan(checks):
    by_id = {}
    for check in checks:
        name = check["id"]
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", name) or name in by_id:
            raise ValueError(f"invalid or repeated check id {name!r}")
        by_id[name] = check
    return [by_id.pop(name) for name in FIRST if name in by_id] + list(by_id.values())


def passed(checks, codes, folder):
    names = [c["id"] for c in checks]
    if not names or sorted(codes) != sorted(names) or any(codes.values()):
        return False
    if sorted(p.name for p in folder.rglob("*.json")) != sorted(f"{name}.json" for name in names):
        return False
    for name in names:
        record = json.loads((folder / f"{name}.json").read_text())
        if (record.get("id") != name or record.get("result") != "pass" or
                record.get("exit_code") != 0 or record.get("timed_out") is not False):
            return False
    return True


def output(*args, **options):
    return subprocess.check_output(args, text=True, **options).strip()


def checkout(source, root, commit, base):
    # The settings install tools beside the checkout. Keep that folder private to this run.
    output("git", "clone", "--quiet", "--local", "--no-checkout", source, root)
    # The examples record the file modes of the checkout. Use the CI checkout modes
    # even on a host where the default makes new files writable by the group.
    output("git", "checkout", "--quiet", "--detach", commit, cwd=root, umask=0o022)
    output("git", "update-ref", "refs/remotes/origin/main", base, cwd=root)
    if output("git", "rev-parse", "HEAD", cwd=root) != commit:
        raise RuntimeError(f"wrong commit in {root}")


def limit_tool(path, tool, cpus, label):
    # The container daemon does not inherit the affinity of its client. Apply the same
    # set to each server, including those that a test starts for itself.
    path.write_text(f"""#!/bin/sh
set -eu
case "$1" in
    run|create)
        action=$1
        shift
        for arg do
            case "$arg" in --cpuset-cpus*|--privileged*) exit 2;; esac
        done
        set -- "$action" --cpuset-cpus={','.join(map(str, cpus))} --label {shlex.quote(label)} "$@"
        ;;
esac
exec {shlex.quote(tool)} "$@"
""")
    path.chmod(0o700)


@contextlib.contextmanager
def tools(folder, cpus):
    folder.mkdir()
    label = "stego.batch=" + secrets.token_hex(16)
    engines = [shutil.which(name) for name in ("docker", "podman") if shutil.which(name)]
    for engine in engines:
        limit_tool(folder / Path(engine).name, engine, cpus, label)
    try:
        yield str(folder) + os.pathsep + os.environ["PATH"]
    finally:
        for engine in engines:
            ids = output(engine, "ps", "-aq", "--filter", "label=" + label).split()
            if ids:
                output(engine, "rm", "-f", *ids)


def postgres_image(root):
    workflow = yaml.safe_load((root / ".github/workflows/batch-test.yml").read_text())
    image = workflow["jobs"]["test"]["services"]["postgres"]["image"]
    if not re.fullmatch(r"mirror\.gcr\.io/library/postgres@sha256:[a-f0-9]{64}", image):
        raise ValueError("expected a pinned PostgreSQL image in batch-test.yml")
    return image.replace("mirror.gcr.io/", "docker.io/")


@contextlib.contextmanager
def postgres(image, env, *, private_seconds=None):
    # Each check has a new cluster. Provisioning changes server roles and PUBLIC access.
    password = secrets.token_hex(24)
    # The private servers use the hub's pgvector 18.6 image. Keep the
    # limits and settings of the hub's per-check PostgreSQL server.
    options = ["--user=70:70", "--memory=2g", "--cpus=2"]
    settings = []
    if private_seconds is not None:
        options = ["--user=postgres", "--memory=768m", "--cpus=1"]
        settings = ["-c", "fsync=off", "-c", "synchronous_commit=off", "-c", "full_page_writes=off",
                    "-c", "password_encryption=scram-sha-256", "-c", "max_connections=200",
                    "-c", "shared_buffers=128MB"]
    container = output(
        "docker", "run", "--rm", "-d", *options, "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--pids-limit=1024", "--shm-size=256m",
        "--tmpfs", "/var/lib/postgresql:rw,size=1400m,mode=1777",
        "--tmpfs", "/var/run/postgresql:rw,size=8m,mode=1777", "-p", "127.0.0.1::5432",
        "-e", "POSTGRES_PASSWORD", "-e", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=trust",
        "--entrypoint", "timeout", image, f"{private_seconds or 3600}s", "docker-entrypoint.sh", "postgres", *settings,
        env=dict(env, POSTGRES_PASSWORD=password))
    try:
        port = output("docker", "port", container, "5432/tcp", env=env).split(":")[-1]
        for _ in range(60):
            if subprocess.run(["docker", "exec", container, "pg_isready", "-h", "127.0.0.1", "-U", "postgres"],
                              env=env, capture_output=True).returncode == 0:
                if private_seconds is not None:
                    for extension in ("vector", "pg_trgm", "btree_gist"):
                        output("docker", "exec", container, "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1",
                               "-U", "postgres", "-d", "postgres", "-c", f"CREATE EXTENSION IF NOT EXISTS {extension}",
                               env=env)
                yield dict(env, DATABASE_URL=f"postgres://postgres:{password}@127.0.0.1:{port}/postgres?sslmode=disable")
                return
            time.sleep(0.5)
        raise RuntimeError("PostgreSQL did not start")
    finally:
        output("docker", "rm", "-f", container, env=env)


def generator_tests(args):
    """Give the generator tests the selection for this build only."""
    if args[:2] != ["go", "test"]:
        raise ValueError("expected the generator test command")
    selected = output("go", "run", "-mod=readonly", "scripts/generator-modules.go")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", selected):
        raise ValueError("missing or invalid generator module selection")
    name = "github.com/910-software-solutions/stego/internal/localtest.generatorSelection"
    return subprocess.run(args[:2] + ["-ldflags", f"-X {name}={selected}"] + args[2:]).returncode


def private_server(args, *, runtime):
    """Run a group of tests on a separate server."""
    images = Path("ci/guest-images.txt").read_text().splitlines()
    image, = [line for line in images if re.fullmatch(r"docker\.io/pgvector/pgvector@sha256:[a-f0-9]{64}", line)]
    # Keep the runtime's environment separate from the compiler's.
    settings = os.environ.copy()
    if runtime:
        for key in ("STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK", "STEGO_REQUIRE_POSTGRES",
                    "STEGO_REQUIRE_PINNED_GO", "STEGO_REQUIRE_NODE", "STEGO_REQUIRE_LATHE"):
            settings.pop(key, None)
    with postgres(image, settings, private_seconds=900 if runtime else 1500) as env:
        env["STEGO_TEST_POSTGRES_DSN"] = env["DATABASE_URL"]
        return subprocess.run(args, env=env).returncode


def run_checks(root, folder, checks, env, workers, image):
    results = folder / "results"
    results.mkdir()

    def one(check):
        name = check["id"]
        start = time.monotonic()
        # Only examples regenerates tracked files. Isolate it from all the source readers.
        cwd = folder / "examples-check" if name == "examples" else root
        database = postgres(image, env) if "postgres" in check.get("needs", []) else contextlib.nullcontext(env)
        command = [sys.executable, "-I", "scripts/sdlc-nightly.py", "run", "--settings", "sdlc.yaml",
                   "--check", name, "--results", str(results)]
        with database as settings, (folder / f"{name}.log").open("w") as log:
            code = subprocess.run(command, cwd=cwd, stdout=log, stderr=subprocess.STDOUT, env=settings).returncode
        print(f"{name} exit {code} in {time.monotonic() - start:.2f}s", flush=True)
        return name, code

    with concurrent.futures.ThreadPoolExecutor(workers) as pool:
        codes = dict(pool.map(one, plan(checks)))
    return passed(checks, codes, results)


def verify_checkout(root, commit, examples=False):
    paths = ["."]
    if examples:
        # Each apply records the compiler revision and a new record checksum.
        # The examples check itself compares generated output and checks drift.
        for name in ("user-management", "user-management-rhsso"):
            state = f"examples/{name}/.stego/state.yaml"
            build = yaml.safe_load((root / state).read_text())["last_applied"]["compiler_build"]
            if build["revision"] != commit or build["source_state"] != "clean":
                raise RuntimeError(f"{name} was not built by the compiler from {commit}")
            paths.append(f":(exclude){state}")
    if (output("git", "rev-parse", "HEAD", cwd=root) != commit or
            output("git", "status", "--porcelain", "--", *paths, cwd=root)):
        raise RuntimeError(f"the tested tree changed in {root}")


def cpu_set(available):
    return sorted(available)[:8]


def main():
    start = time.monotonic()
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", default="origin/main")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    cpus = cpu_set(os.sched_getaffinity(0))
    os.sched_setaffinity(0, cpus)
    source = Path(__file__).resolve().parent.parent
    commit = output("git", "rev-parse", "HEAD", cwd=source)
    branch = output("git", "branch", "--show-current", cwd=source) or os.environ["SDLC_BRANCH"]
    base = output("git", "rev-parse", "--verify", "--end-of-options", args.base + "^{commit}", cwd=source)
    folder = args.out.resolve()
    if folder.is_relative_to(source):
        parser.error("put the output outside the source tree")
    folder.mkdir(mode=0o700)
    print(f"Testing {commit} with base {base} on CPUs {cpus}", flush=True)
    root = folder / "stego"
    checkout(source, root, commit, base)
    settings = runpy.run_path(str(root / "scripts/sdlc-nightly.py"))["settings_of"](root / "sdlc.yaml")
    image = postgres_image(root)
    with tools(folder / "bin", cpus) as path:
        # Keep CI's stricter ledger checks and require the architecture view in a real browser.
        browser = (os.environ.get("STEGO_BROWSER") or shutil.which("google-chrome") or
                   shutil.which("chromium") or shutil.which("chromium-browser"))
        if not browser:
            raise RuntimeError("the batch needs Chrome or Chromium")
        env = dict(os.environ, PATH=path, SDLC_BASE=base, SDLC_BRANCH=branch, GOMAXPROCS="2", GOWORK="off",
                   CI="true", STEGO_BROWSER=browser, STEGO_REQUIRE_BROWSER_VIEW="1")
        env.pop("DATABASE_URL", None)
        for key in ("GITHUB_TOKEN", "GH_TOKEN", "SSH_AUTH_SOCK"):
            env.pop(key, None)
        with (folder / "setup.log").open("w") as log:
            subprocess.run(["bash", "-euo", "pipefail", "-c", settings["setup"]], cwd=root, env=env,
                           stdout=log, stderr=subprocess.STDOUT, timeout=3600, check=True)
        env["PATH"] = str(folder / "pinned-sdk/go/bin") + os.pathsep + path
        checkout(source, folder / "examples-check", commit, base)
        # The database and browser checks wait for services. Keep work ready for
        # the same CPUs while these checks wait.
        ok = run_checks(root, folder, settings["checks"], env, min(6, len(cpus)), image)
        verify_checkout(root, commit)
        if ok:
            verify_checkout(folder / "examples-check", commit, examples=True)
    summary = dict(commit=commit, base=base, cpus=cpus, checks=len(settings["checks"]),
                   elapsed_ms=round((time.monotonic() - start) * 1000), result="pass" if ok else "fail")
    (folder / "batch.json").write_text(json.dumps(summary) + "\n")
    print(json.dumps(summary))
    return 0 if ok else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["generator-tests"]:
        sys.exit(generator_tests(sys.argv[2:]))
    if sys.argv[1:2] in (["runtime-server"], ["private-server"]):
        sys.exit(private_server(sys.argv[2:], runtime=sys.argv[1] == "runtime-server"))
    sys.exit(main())
