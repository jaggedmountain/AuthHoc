#!/usr/bin/env bash
# Run the OpenID conformance suite against AuthHoc, start to finish, with no browser clicking.
#
#   deploy/conformance/run.sh              # Basic, Config, Form Post and RP-Initiated Logout OP plans
#   deploy/conformance/run.sh basic        # just one: basic | config | formpost | logout
#   deploy/conformance/run.sh --down       # stop and remove the stack afterwards
#
# Rebuilds AuthHoc from the working tree every time, so it always tests what is checked out.
# Exported results land in deploy/conformance/results/ (gitignored).
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
suite="${SUITE_DIR:-$(cd "$here/../../../conformance-suite" && pwd)}"
compose=(docker compose -f "$suite/docker-compose-local.yml")
config=/conformance/suite-config.json

down=false
selected=()
for arg in "$@"; do
  case "$arg" in
    --down) down=true ;;
    *) selected+=("$arg") ;;
  esac
done
[ ${#selected[@]} -eq 0 ] && selected=(basic config formpost logout)

plans=()
for name in "${selected[@]}"; do
  case "$name" in
    basic)    plans+=("oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]" "$config") ;;
    config)   plans+=("oidcc-config-certification-test-plan" "$config") ;;
    formpost) plans+=("oidcc-formpost-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]" "$config") ;;
    logout)   plans+=("oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]" "$config") ;;
    *) echo "unknown plan '$name' (expected: basic config formpost logout)" >&2; exit 2 ;;
  esac
done

echo "==> Building AuthHoc and starting the suite"
"${compose[@]}" up -d --build
# Always restart AuthHoc, even when its image is unchanged: the seed is read once at startup, so an edited
# seed.json would otherwise be ignored. It also gives every run the same fresh in-memory state.
"${compose[@]}" up -d --force-recreate --no-deps authhoc

# The suite server is a Spring app and takes a while; AuthHoc is quicker. Wait for both from the host side.
wait_for() {
  local what=$1 url=$2
  for _ in $(seq 1 90); do
    if curl -sk -o /dev/null --max-time 3 "$url"; then return 0; fi
    sleep 2
  done
  echo "timed out waiting for $what at $url" >&2
  exit 1
}
echo "==> Waiting for the suite and AuthHoc"
wait_for "suite API" "https://localhost.emobix.co.uk:9443/api/runner/available"
wait_for "AuthHoc discovery" "https://authhoc.localhost:9445/.well-known/openid-configuration"

mkdir -p "$here/results"
echo "==> Running: ${selected[*]}"

set +e
# Skips listed in expected-skips.json are features AuthHoc deliberately lacks; any other skip still fails the run.
"${compose[@]}" run --rm runner --export-dir /conformance/results --verbose \
  --expected-skips-file /conformance/expected-skips.json "${plans[@]}"
status=$?
set -e

echo
echo "Results: $here/results   ·   Suite UI: https://localhost.emobix.co.uk:9443"
if $down; then
  echo "==> Stopping the stack"
  "${compose[@]}" down
fi
exit $status
