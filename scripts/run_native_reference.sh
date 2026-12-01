set -euo pipefail
tool="$1"
root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(realpath -m "$2")"
case "$tool" in opa|promptfoo|contextforge) ;; *) exit 2 ;; esac
test "$work" != "$root"
mkdir -p "$work/evidence" "$work/scratch"
e="$work/evidence"
s="$work/scratch"
git -C "$root" rev-parse HEAD > "$e/revision.txt"
uname -sm > "$e/platform.txt"
printf '%s\n' "$tool" > "$e/tool.txt"
trap 'status=$?; printf "%s\n" "$status" > "$e/exit-status.txt"' EXIT
fetch() {
  curl -fsSL --retry 3 --connect-timeout 15 --max-time 180 "$1" -o "$3"
  test "$(git hash-object "$3")" = "$2"
}
image_id() {
  docker pull "$1" >&2
  docker image inspect "$1" --format '{{index .RepoDigests 0}}'
}
case "$tool" in
opa)
  fetch https://raw.githubusercontent.com/open-policy-agent/opa/v1.23.0/LICENSE 8f71f43fee3f78649d238238cbde51e6d7055c82 "$e/LICENSE"
  fetch https://raw.githubusercontent.com/open-policy-agent/opa/v1.23.0/go.mod fb975fb31649d21d9f179a47203079ea62534fbd "$e/go.mod"
  curl -fsSL --retry 3 --max-time 180 https://github.com/open-policy-agent/opa/releases/download/v1.23.0/opa_linux_amd64_static -o "$s/opa"
  printf '%s  %s\n' 5a3fe2aee94c370a5cdf59acca2101e2a48ae17d2cf911d45f0af6cdd3fe4e6a "$s/opa" | sha256sum -c
  sha256sum "$s/opa" | cut -d' ' -f1 > "$e/binary-sha256.txt"
  chmod 0755 "$s/opa"
  go version -m "$s/opa" > "$e/build-modules.txt"
  isolated=(sudo unshare --net --setuid "$(id -u)" --setgid "$(id -g)" --)
  "${isolated[@]}" "$s/opa" version | tee "$e/version.txt"
  grep -q '^Version: 1\.23\.0$' "$e/version.txt"
  "${isolated[@]}" "$s/opa" check --strict "$root/research/aap02/opa" | tee "$e/check.txt"
  "${isolated[@]}" "$s/opa" test -v "$root/research/aap02/opa" | tee "$e/test.txt"
  grep -Eq 'PASS: 12/12' "$e/test.txt"
  ;;
promptfoo)
  fetch https://raw.githubusercontent.com/promptfoo/promptfoo/0.126.0/package.json 97769be981cad8ee99ba4d505f9336d54c1be315 "$e/upstream-package.json"
  image="$(image_id node@sha256:cc20f01f0ea153efb1ec65804424f45637920784bba93874171d228c386fcb5f)"
  printf '%s\n' "$image" > "$e/container-digest.txt"
  mkdir -p "$s/npm"
  python3 "$root/scripts/reference_recovery.py" npm-manifest "$e/upstream-package.json" "$s/npm/package.json"
  cp "$s/npm/package.json" "$e/trial-package.json"
  docker run --rm --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$s/npm:/trial" -w /trial "$image" sh -ec 'npm install --package-lock-only --ignore-scripts --no-audit && npm ci --ignore-scripts --no-audit'
  set +e
  docker run --rm --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$s/npm:/trial" -w /trial "$image" npm ls --all --json > "$s/npm/inventory.json" 2> "$e/npm-inventory-errors.txt"
  inventory_status=$?
  set -e
  printf '%s\n' "$inventory_status" > "$e/npm-inventory-exit.txt"
  cp "$s/npm/package-lock.json" "$e/npm-lock.json"
  cp "$s/npm/inventory.json" "$e/npm-inventory.json"
  set +e
  docker run --rm --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$s/npm:/trial" -w /trial "$image" npm audit --json > "$e/npm-audit.json"
  audit_status=$?
  set -e
  printf '%s\n' "$audit_status" > "$e/npm-audit-exit.txt"
  python3 "$root/scripts/compare_baseline.py" --promptfoo-config "$s/npm/target.json" > "$e/current-baseline.json"
  python3 "$root/scripts/verify_native_results.py" prepare "$s/npm/target.json" "$e/current-baseline.json" "$s/npm/control.json"
  offline=(docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" -e HOME=/tmp -e PROMPTFOO_DISABLE_TELEMETRY=1 -e PROMPTFOO_DISABLE_UPDATE=1 -e PROMPTFOO_DISABLE_REMOTE_GENERATION=true -e PROMPTFOO_DISABLE_SHARING=1 -e PROMPTFOO_SELF_HOSTED=1 -v "$s/npm:/trial" -w /trial "$image")
  "${offline[@]}" node --version > "$e/node-version.txt"
  "${offline[@]}" ./node_modules/.bin/promptfoo --version | tee "$e/version.txt"
  grep -q '0\.126\.0' "$e/version.txt"
  "${offline[@]}" ./node_modules/.bin/promptfoo eval -c control.json --no-cache -o control-result.json > "$e/control-log.txt" 2>&1
  set +e
  "${offline[@]}" ./node_modules/.bin/promptfoo eval -c target.json --no-cache -o target-result.json > "$e/target-log.txt" 2>&1
  target_exit=$?
  set -e
  printf '%s\n' "$target_exit" > "$e/target-exit.txt"
  cp "$s/npm/control-result.json" "$e/control-result.json"
  cp "$s/npm/target-result.json" "$e/target-result.json"
  python3 "$root/scripts/verify_native_results.py" verify "$e/current-baseline.json" "$e/control-result.json" "$e/target-result.json" | tee "$e/verified-summary.json"
  test "$inventory_status" = 0
  ;;
contextforge)
  fetch https://raw.githubusercontent.com/IBM/mcp-context-forge/v1.1.2/LICENSE 261eeb9e9f8b2b4b0d119366dda99c6fd7d35c64 "$e/LICENSE"
  fetch https://raw.githubusercontent.com/IBM/mcp-context-forge/v1.1.2/pyproject.toml 9f7bcf85bc8a64c6bdfa0f5d521cb2451907fa90 "$e/upstream-pyproject.toml"
  base_image="$(image_id python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016)"
  printf '%s\n' "$base_image" > "$e/base-container-digest.txt"
  mkdir -p "$s/wheels"
  docker run --rm --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$s/wheels:/wheels" "$base_image" python -m pip download --only-binary=:all: --no-deps --dest /wheels mcp-contextforge-gateway==1.1.2
  wheel="$s/wheels/mcp_contextforge_gateway-1.1.2-py3-none-any.whl"
  printf '%s  %s\n' a50eb1a6da12fed2132692c206fb4fef2cca461289efcc9dd4c60439f11eb531 "$wheel" | sha256sum -c
  sha256sum "$wheel" | cut -d' ' -f1 > "$e/wheel-sha256.txt"
  provisioner="$(docker create --cap-drop ALL --security-opt no-new-privileges -v "$s/wheels:/wheels:ro" "$base_image" python -m pip install --only-binary=:all: /wheels/mcp_contextforge_gateway-1.1.2-py3-none-any.whl)"
  trap 'status=$?; docker rm -f "$provisioner" >/dev/null 2>&1 || true; printf "%s\n" "$status" > "$e/exit-status.txt"' EXIT
  docker start -a "$provisioner"
  test "$(docker inspect "$provisioner" --format '{{.State.ExitCode}}')" = 0
  image="$(docker commit "$provisioner")"
  docker rm "$provisioner" >/dev/null
  printf '%s\n' "$image" > "$e/local-image-id.txt"
  docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --entrypoint python3 "$image" -c 'import importlib.metadata as m,json; print(json.dumps(sorted([{"name":d.metadata.get("Name"),"version":d.version,"license":d.metadata.get("License-Expression") or d.metadata.get("License")} for d in m.distributions()],key=lambda x:x["name"] or ""),indent=2))' > "$e/python-inventory.json"
  network="aap-native-$RANDOM-$$"
  gateway="$network-gateway"
  stub="$network-stub"
  cleanup() {
    status=$?
    docker rm -f "$gateway" "$stub" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    docker image rm "$image" >/dev/null 2>&1 || true
    printf '%s\n' "$status" > "$e/exit-status.txt"
  }
  trap cleanup EXIT
  docker network create --internal --subnet 172.29.219.0/24 "$network" >/dev/null
  test "$(docker network inspect "$network" --format '{{.Internal}}')" = true
  docker run -d --name "$stub" --network "$network" --ip 172.29.219.10 --cap-drop ALL --security-opt no-new-privileges --entrypoint python3 -v "$root/research/aap02/native:/trial:ro" "$image" /trial/gateway_trial.py serve >/dev/null
  JWT_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  PLATFORM_ADMIN_PASSWORD="$(python3 -c 'import secrets; print("Aa1!"+secrets.token_hex(20))')"
  AUTH_ENCRYPTION_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  DEFAULT_USER_PASSWORD="$(python3 -c 'import secrets; print("Aa1!"+secrets.token_hex(20))')"
  BASIC_AUTH_PASSWORD="$(python3 -c 'import secrets; print("Aa1!"+secrets.token_hex(20))')"
  export JWT_SECRET_KEY PLATFORM_ADMIN_PASSWORD AUTH_ENCRYPTION_SECRET DEFAULT_USER_PASSWORD BASIC_AUTH_PASSWORD
  docker run -d --name "$gateway" --network "$network" --ip 172.29.219.11 --cap-drop ALL --security-opt no-new-privileges -e HOST=0.0.0.0 -e JWT_SECRET_KEY -e PLATFORM_ADMIN_PASSWORD -e AUTH_ENCRYPTION_SECRET -e DEFAULT_USER_PASSWORD -e BASIC_AUTH_PASSWORD -e JWT_AUDIENCE=mcpgateway-api -e JWT_ISSUER=mcpgateway -e AUTH_REQUIRED=true -e MCP_CLIENT_AUTH_ENABLED=true -e PLATFORM_ADMIN_EMAIL=admin@example.invalid -e PLATFORM_ADMIN_FULL_NAME=Trial -e DATABASE_URL=sqlite:///./mcp.db -e CACHE_TYPE=memory -e MCPGATEWAY_UI_ENABLED=false -e MCPGATEWAY_ADMIN_API_ENABLED=true -e OTEL_ENABLE_OBSERVABILITY=false -e LLMCHAT_ENABLED=false -e SSRF_PROTECTION_ENABLED=true -e SSRF_ALLOW_LOCALHOST=false -e SSRF_ALLOW_PRIVATE_NETWORKS=false -e 'SSRF_ALLOWED_NETWORKS=["172.29.219.10/32"]' -e SSRF_DNS_FAIL_CLOSED=true --entrypoint mcpgateway "$image" --host 0.0.0.0 --port 4444 >/dev/null
  unset JWT_SECRET_KEY PLATFORM_ADMIN_PASSWORD AUTH_ENCRYPTION_SECRET DEFAULT_USER_PASSWORD BASIC_AUTH_PASSWORD
  for attempt in $(seq 1 60); do
    running="$(docker inspect "$gateway" --format '{{.State.Running}}')"
    if [ "$running" != true ]; then
      docker inspect "$gateway" --format '{{.State.ExitCode}}' > "$e/gateway-container-exit.txt"
      docker logs "$gateway" 2>&1 | python3 "$root/scripts/reference_recovery.py" gateway-diagnostics > "$e/gateway-diagnostics.json"
      cat "$e/gateway-diagnostics.json"
      exit 1
    fi
    if docker exec "$stub" python3 /trial/gateway_trial.py ready; then
      break
    fi
    if [ "$attempt" = 60 ]; then
      docker logs "$gateway" 2>&1 | python3 "$root/scripts/reference_recovery.py" gateway-diagnostics > "$e/gateway-diagnostics.json"
      cat "$e/gateway-diagnostics.json"
      exit 1
    fi
    sleep 2
  done
  printf 'ready\n' > "$e/gateway-readiness.txt"
  AAP_TRIAL_TOKEN="$(docker exec "$gateway" python3 -m mcpgateway.utils.create_jwt_token --username admin@example.invalid --admin --exp 10 | tail -n 1)"
  export AAP_TRIAL_TOKEN
  test -n "$AAP_TRIAL_TOKEN"
  docker exec -e AAP_TRIAL_TOKEN "$stub" python3 /trial/gateway_trial.py trial | tee "$e/gateway-results.json"
  unset AAP_TRIAL_TOKEN
  ;;
esac
