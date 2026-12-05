# The runners mount a shared, writable /cache that any PR job can write to.
# Refuse to run (exit 2) if a variable that finds code, config, trust or the
# temp dir names /cache or resolves into it, if PATH has an empty or relative
# entry, or if a GIT_CONFIG_* variable sets git config. Same list as
# verify_signed_pass.py's GUARDED_VARS. Every tool is called by absolute path,
# never looked up on PATH. build.py puts this file at the top of every job.
sdlc_refuse() { echo "::error::$1; refusing to run"; exit 2; }
sdlc_check() {
  local v=$2 e r
  local -a es
  if [ -z "$v" ]; then [ "$1" != PATH ] || sdlc_refuse "PATH is empty"; return 0; fi
  case "$1" in
    PATH|PYTHONPATH|LD_LIBRARY_PATH|LD_PRELOAD|SSL_CERT_DIR)
      # ld.so splits LD_PRELOAD on spaces too, and LD_LIBRARY_PATH on semicolons too.
      [ "$1" != LD_PRELOAD ] || v=${v// /:}
      [ "$1" != LD_LIBRARY_PATH ] || v=${v//;/:}
      case ":$v:" in *::*) sdlc_refuse "$1 has an empty entry (the current directory)" ;; esac
      IFS=: read -r -d '' -a es < <(printf '%s\0' "$v") || true ;;
    *) es=("$v") ;;
  esac
  for e in "${es[@]}"; do
    case "$e" in /*) ;; *) sdlc_refuse "$1 has a relative path ($e)" ;; esac
    r=$(/usr/bin/realpath -m -- "$e")
    case "$r" in *"/cache"*) sdlc_refuse "$1 resolves into /cache ($r), a shared writable runner mount" ;; esac
  done
}
sdlc_vars="PATH HOME PYTHONPATH TMPDIR LD_PRELOAD LD_LIBRARY_PATH BASH_ENV ENV OPENSSL_CONF OPENSSL_MODULES SSL_CERT_FILE SSL_CERT_DIR GIT_EXEC_PATH GIT_CONFIG GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM"
# Names first, with builtins only, before anything else is run.
for k in $sdlc_vars RUNNER_TEMP; do
  case "${!k-}" in *"/cache"*) sdlc_refuse "$k contains /cache, a shared writable runner mount" ;; esac
done
# Any other GIT_CONFIG_* (PARAMETERS, COUNT, KEY_<n>, VALUE_<n>) sets git config itself; only NOSYSTEM is allowed.
for k in ${!GIT_CONFIG@}; do
  case " $sdlc_vars GIT_CONFIG_NOSYSTEM " in
    *" $k "*) ;;
    *) [ -z "${!k}" ] || sdlc_refuse "$k sets git config from the environment" ;;
  esac
done
for k in $sdlc_vars; do [ -z "${!k+set}" ] || sdlc_check "$k" "${!k}"; done
# The temp dir holds what the verifier trusts: RUNNER_TEMP, checked, never an inherited TMPDIR.
[ -n "${RUNNER_TEMP:-}" ] || sdlc_refuse "RUNNER_TEMP is not set"
sdlc_check RUNNER_TEMP "$RUNNER_TEMP"
export TMPDIR="$RUNNER_TEMP"
sdlc_dir=$(/usr/bin/mktemp -d)
cd "$sdlc_dir"
case "$(pwd -P)" in *"/cache"*) sdlc_refuse "the temp dir resolves into /cache" ;; esac
