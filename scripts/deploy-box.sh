#!/usr/bin/env bash
# Deploy a commit of this repo to the PRODUCTION MCP box (mcp.clockchain.network) over AWS SSM.
#
# This is RUNBOOK step 3 (infra/clockchain-mcp/RUNBOOK.md) as one command, with the guard rails
# learned on 2026-09-11: the box is the AWS EC2 instance running Caddy + docker-compose; the GitHub
# "Deploy MCP to Cloud Run" workflow is NOT production.
#
#   scripts/deploy-box.sh <commit-sha> [--yes] [--full-restart] [--allow-infra-drift]   (any order)
#
# Two modes. The DEFAULT is CODE-ONLY; the full-unit restart needs --full-restart.
#
#   code-only (default): recreates ONLY the mcp container. caddy (so /acm4/*, /mcp anchoring and
#     TLS) and the v2 host keep running. On the box it runs the checked-out repo copy
#     `infra/clockchain-mcp/compose-up.sh --only mcp`, which does the same SSM/env preparation the
#     systemd unit does and then `docker compose up -d --no-deps --build --wait --wait-timeout 180 mcp`.
#     Beforehand it refreshes the installed wrapper + unit WITHOUT restarting
#     (install-clockchain-mcp-deploy-assets.sh --no-restart), so a later reboot or full restart runs
#     the same compose-up.sh that just deployed mcp. Role handles (ccra_/csha_) and handshake state survive on the
#     mcp_state volume; in-flight calls, long-polls and in-memory counters don't, so the notice/freeze rule still
#     applies (spec, "Deploy blast radius"; RUNBOOK, "What a restart loses").
#     Before checking anything out it REFUSES (box untouched) when
#       - the target's installer/compose-up.sh predate code-only deploys (a rollback to a pre-code-only
#         SHA would otherwise silently become a full restart): exit 4, use --full-restart;
#       - the deploy diff touches the Caddyfile, docker-compose.yml, the unit, the installer or
#         compose-up.sh (infra drift this mode would not apply to caddy/host): exit 5, use
#         --full-restart, or --allow-infra-drift to install them to disk and recreate only mcp anyway.
#
#   --full-restart: the previous behaviour, for infra/config changes. The installer refreshes the
#     wrapper + unit and `systemctl restart clockchain-mcp`, whose ExecStop is `docker compose down`:
#     mcp, host AND caddy are recreated (/mcp, /acm4/*, the handshake surface and anchoring drop
#     for ~seconds). Notify the travel_mvp orchestrator and the ACM4 production owner first.
#
# Prerequisite: the box's checkout fetches from the public mirror thetangstr/clockchain-developer-tools
# (remote `origin` on the box), not from clockchain-network/clockchain-mcp. Fast-forward push a merged
# commit to the mirror's main first; otherwise the box-side checks fail with "path ... exists on disk,
# but not in <sha>" and nothing is deployed. Locally, before any SSM call, this script checks the SHA
# is on origin/main AND is the mirror's main or an ancestor of it (CLOCKCHAIN_BOX_MIRROR_URL overrides
# the mirror URL).
#
# What it does, on the box, as root via SSM Run Command:
#   1. refuses to run if the checkout at /opt/clockchain-mcp/app has local changes (prints them) —
#      a blind checkout once nearly reverted production's gateway wiring; commit the box's edits to
#      the repo instead (they are in git since PR "D8")
#   2. git fetch + checkout --detach <sha> as the checkout owner
#   3. pre-builds the mcp image (no downtime), then either (code-only) installs the deploy assets
#      without restart and recreates mcp alone, or (--full-restart) runs the installer, which
#      restarts the whole unit
#   4. prints container status, and in code-only mode the caddy/host/mcp container created/started
#      times before and after, so you can see caddy and host were not recreated
# Local exit codes: 0 deployed; 64 usage; 3/4/5 box-side refusal (dirty checkout / target predates
# code-only / infra drift), printed as "REFUSED (exit N): <reason> — production unchanged";
# 1 anything else, including a failed remote run ("deploy FAILED ... see the runbook rollback").
# Then, from this machine: the runbook canaries and the read-only clock gates G0.1–G0.5
# (needs CC_MCP_TOKEN for the gates; skipped if unset).
#
# Requires: aws CLI with SSM access to the instance (user Yang works), jq. Never prints secrets.
set -euo pipefail

INSTANCE_ID="${CLOCKCHAIN_BOX_INSTANCE_ID:-i-0d6765d143da7e1ea}"
AWS_REGION="${AWS_REGION:-us-west-2}"
APP_ROOT="${CLOCKCHAIN_MCP_APP_ROOT:-/opt/clockchain-mcp/app}"
BASE_URL="${CLOCKCHAIN_MCP_URL:-https://mcp.clockchain.network}"
MIRROR_URL="${CLOCKCHAIN_BOX_MIRROR_URL:-https://github.com/thetangstr/clockchain-developer-tools.git}"

usage() { echo "usage: $0 <full-commit-sha> [--yes] [--full-restart] [--allow-infra-drift]   (flags in any order)" >&2; exit 64; }

SHA=""
CONFIRM=0
MODE=code-only
ALLOW_INFRA_DRIFT=0
for arg in "$@"; do
  case "$arg" in
    --yes) CONFIRM=1 ;;
    --full-restart) MODE=full-restart ;;
    --allow-infra-drift) ALLOW_INFRA_DRIFT=1 ;;
    -*) usage ;;
    *) [[ -z "$SHA" ]] || usage; SHA="$arg" ;;
  esac
done
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || usage

# Print the mode loudly (stderr, so it is visible however stdout is used).
if [[ "$MODE" == "full-restart" ]]; then
  cat >&2 <<'BANNER'
==============================================================================
 MODE: FULL RESTART (--full-restart)
 systemctl restart clockchain-mcp => docker compose down + up: mcp, host AND caddy are
 recreated. /mcp, /acm4/* (frozen ACM4 path), the handshake surface and anchoring all drop.
 REMINDER: the travel_mvp orchestrator AND the ACM4 production owner must have been
 notified (notice/freeze rule) before you continue.
==============================================================================
BANNER
else
  cat >&2 <<'BANNER'
==============================================================================
 MODE: CODE-ONLY (default)
 Recreates ONLY the mcp container (compose up --no-deps mcp). caddy and host keep running.
 In-flight calls and long-polls drop; ccra_/csha_ handles survive. The notice/freeze rule still applies.
 Refuses if the deploy changes infra files (Caddyfile, compose file, unit, installer,
 compose-up.sh) or the target predates code-only deploys: use --full-restart.
==============================================================================
BANNER
  [[ "$ALLOW_INFRA_DRIFT" == 1 ]] && echo " --allow-infra-drift: infra changes will be installed to disk but NOT applied to caddy/host." >&2
fi

# The script run on the box, as root, via SSM. Parameters are prepended as shell-quoted
# assignments; the body is a quoted heredoc, so nothing in it expands on this machine.
REMOTE_BODY=$(cat <<'EOF'
set -euo pipefail
cd "$APP_ROOT"
OWNER=$(stat -c %U .)
G=(sudo -u "$OWNER" git -c "safe.directory=$APP_ROOT")
DC=(docker compose -f infra/clockchain-mcp/docker-compose.yml)
INSTALLER=infra/scripts/install-clockchain-mcp-deploy-assets.sh
COMPOSE_UP=infra/clockchain-mcp/compose-up.sh
echo "box: mode=$MODE before=$("${G[@]}" rev-parse --short HEAD) $(date -u +%FT%TZ)"
DIRTY=$("${G[@]}" status --short)
if [[ -n "$DIRTY" ]]; then
  echo "REFUSING: the box checkout has local changes. Commit them to the repo (or preserve them on a local branch) first:"
  echo "$DIRTY"
  exit 3
fi
"${G[@]}" fetch --quiet origin main </dev/null
if [[ "$MODE" == "code-only" ]]; then
  # Checked BEFORE the checkout, so a refusal leaves the box exactly as it was.
  # 1. The target's own installer/wrapper must support the code-only flags. Older versions
  #    ignore --no-restart (=> systemctl restart, i.e. compose down/up) and --only mcp (=> full up).
  TARGET_INSTALLER=$("${G[@]}" show "$SHA:$INSTALLER")
  TARGET_COMPOSE_UP=$("${G[@]}" show "$SHA:$COMPOSE_UP")
  if [[ "$TARGET_INSTALLER" != *"deploy-box: supports --no-restart"* || "$TARGET_COMPOSE_UP" != *"deploy-box: supports --only mcp"* ]]; then
    echo "REFUSING: target predates code-only deploy; re-run with --full-restart"
    exit 4
  fi
  # 2. Infra drift: code-only never applies these to caddy/host.
  INFRA=$("${G[@]}" diff --name-only HEAD "$SHA" -- \
    infra/clockchain-mcp/Caddyfile infra/clockchain-mcp/docker-compose.yml \
    infra/clockchain-mcp/clockchain-mcp.service "$INSTALLER" "$COMPOSE_UP")
  if [[ -n "$INFRA" ]]; then
    echo "infra files changed by this deploy:"
    echo "$INFRA"
    if [[ "$ALLOW_INFRA_DRIFT" != 1 ]]; then
      echo "REFUSING: infra drift in code-only mode; re-run with --full-restart (after the notices) or --allow-infra-drift"
      exit 5
    fi
    echo "WARNING: --allow-infra-drift: installing these to disk; caddy/host keep their current config until a full restart."
  fi
fi
"${G[@]}" checkout --quiet --detach "$SHA" </dev/null
echo "box: after=$("${G[@]}" rev-parse --short HEAD)"
echo "box: pre-build $(date -u +%FT%TZ)"
"${DC[@]}" build mcp </dev/null 2>&1 | tail -1
container_times() {
  local id
  # compose warns about every unset interpolation variable here (this shell has no compose env);
  # the listing does not need them, so its stderr is dropped.
  for id in $("${DC[@]}" ps -aq caddy host mcp </dev/null 2>/dev/null); do
    docker inspect -f '{{.Name}} created={{.Created}} started={{.State.StartedAt}}' "$id" </dev/null
  done
}
if [[ "$MODE" == "full-restart" ]]; then
  echo "box: FULL RESTART: install + systemctl restart (mcp, host, caddy recreated) $(date -u +%FT%TZ)"
  "$INSTALLER" </dev/null
else
  echo "box: container times BEFORE (code-only):"
  container_times
  echo "box: CODE-ONLY: install deploy assets without restart, then compose-up.sh --only mcp $(date -u +%FT%TZ)"
  "$INSTALLER" --no-restart </dev/null
  "$COMPOSE_UP" --only mcp </dev/null
  echo "box: container times AFTER (code-only; caddy and host created= must be unchanged):"
  container_times
fi
echo "box: up $(date -u +%FT%TZ) mode=$MODE systemd=$(systemctl is-active clockchain-mcp)"
docker ps --format '{{.Names}} {{.Status}}' </dev/null
EOF
)
REMOTE_SCRIPT="$(printf 'MODE=%q\nSHA=%q\nAPP_ROOT=%q\nALLOW_INFRA_DRIFT=%q\n' "$MODE" "$SHA" "$APP_ROOT" "$ALLOW_INFRA_DRIFT")
$REMOTE_BODY"

# Test hooks (infra/test/deploy-assets.test.mjs). Neither touches git, AWS or the box.
if [[ "${DEPLOY_BOX_TEST_PARSE_ONLY_DO_NOT_DEPLOY:-0}" == "1" ]]; then
  echo "PARSE ONLY — nothing deployed" >&2
  echo "mode=$MODE sha=$SHA confirm=$CONFIRM allow_infra_drift=$ALLOW_INFRA_DRIFT"
  exit 0
fi
if [[ "${DEPLOY_BOX_TEST_RENDER_REMOTE_DO_NOT_DEPLOY:-0}" == "1" ]]; then
  echo "RENDER ONLY — nothing deployed" >&2
  printf '%s\n' "$REMOTE_SCRIPT"
  exit 0
fi

command -v aws >/dev/null || { echo "aws CLI required" >&2; exit 1; }
command -v jq >/dev/null || { echo "jq required" >&2; exit 1; }

# The commit must exist on origin/main (deploy what was reviewed, not a local branch).
git fetch -q origin main
git merge-base --is-ancestor "$SHA" origin/main || { echo "$SHA is not on origin/main — merge it first." >&2; exit 1; }
# The box fetches from the public mirror (its `origin`), not from this repo's origin: the SHA must be
# the mirror's main or an ancestor of it, or the box-side checkout fails.
# GIT_TERMINAL_PROMPT=0: never hang on a credential prompt (a public mirror needs none).
MIRROR_MAIN=$(GIT_TERMINAL_PROMPT=0 git ls-remote "$MIRROR_URL" refs/heads/main 2>/dev/null | cut -f1 || true)
[[ "$MIRROR_MAIN" =~ ^[0-9a-f]{40}$ ]] || { echo "cannot read main of the box's mirror $MIRROR_URL — nothing was sent to the box." >&2; exit 1; }
if [[ "$MIRROR_MAIN" != "$SHA" ]]; then
  git cat-file -e "$MIRROR_MAIN^{commit}" 2>/dev/null || GIT_TERMINAL_PROMPT=0 git fetch -q "$MIRROR_URL" main ||
    { echo "cannot fetch main of the box's mirror $MIRROR_URL — nothing was sent to the box." >&2; exit 1; }
  git merge-base --is-ancestor "$SHA" "$MIRROR_MAIN" || {
    echo "$SHA is not on the box's mirror: $MIRROR_URL main is ${MIRROR_MAIN:0:12}. The box fetches only from the mirror; fast-forward push it first (git push $MIRROR_URL $SHA:refs/heads/main). Nothing was sent to the box." >&2
    exit 1
  }
fi
echo "deploying $(git log -1 --format='%h %s' "$SHA") to $INSTANCE_ID ($BASE_URL), mode=$MODE"
if [[ "$CONFIRM" != 1 ]]; then
  if [[ "$MODE" == "full-restart" ]]; then
    read -r -p "FULL RESTART of production (mcp + host + caddy; /mcp, /acm4/*, handshake down ~seconds). travel_mvp orchestrator and ACM4 owner notified? Continue? [y/N] " ans
  else
    read -r -p "CODE-ONLY deploy: recreates the mcp container (/mcp + handshake surface blip; caddy and host untouched). Continue? [y/N] " ans
  fi
  [[ "$ans" == "y" || "$ans" == "Y" ]] || { echo "aborted"; exit 1; }
fi

PARAMS=$(jq -cn --arg s "bash -s <<'EOS'
$REMOTE_SCRIPT
EOS
" '{commands: [$s], executionTimeout: ["1800"]}')
CMD_ID=$(aws --region "$AWS_REGION" ssm send-command --instance-ids "$INSTANCE_ID" --document-name AWS-RunShellScript \
  --comment "deploy clockchain-mcp $SHA $MODE (scripts/deploy-box.sh)" --parameters "$PARAMS" --query 'Command.CommandId' --output text)
echo "ssm command $CMD_ID"
STATUS=InProgress
while [[ "$STATUS" == "InProgress" || "$STATUS" == "Pending" || "$STATUS" == "Delayed" ]]; do
  sleep 10
  STATUS=$(aws --region "$AWS_REGION" ssm get-command-invocation --command-id "$CMD_ID" --instance-id "$INSTANCE_ID" --query Status --output text 2>/dev/null || echo Pending)
done
INVOCATION=$(aws --region "$AWS_REGION" ssm get-command-invocation --command-id "$CMD_ID" --instance-id "$INSTANCE_ID" --output json)
REMOTE_OUT=$(jq -r '.StandardOutputContent // ""' <<<"$INVOCATION")
jq -r '.StandardOutputContent // "", .StandardErrorContent // ""' <<<"$INVOCATION"
if [[ "$STATUS" != "Success" ]]; then
  REMOTE_RC=$(jq -r '.ResponseCode // -1' <<<"$INVOCATION")
  REFUSAL=$(grep -m1 '^REFUSING:' <<<"$REMOTE_OUT" || true)
  # Box-side refusals (3 dirty checkout, 4 pre-code-only target, 5 infra drift) all happen before
  # the checkout and print a REFUSING: line: production is untouched. Both signals are required,
  # so an unrelated child exit code of 3-5 is still reported as a real failure.
  if [[ "$REMOTE_RC" =~ ^[345]$ && -n "$REFUSAL" ]]; then
    echo "REFUSED (exit $REMOTE_RC): ${REFUSAL#REFUSING: } — production unchanged" >&2
    exit "$REMOTE_RC"
  fi
  echo "deploy FAILED ($STATUS, exit $REMOTE_RC) — production may be on the previous build; see the runbook rollback." >&2
  exit 1
fi

echo "--- canaries (RUNBOOK)"
code() { curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$@"; }
INIT='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"deploy-box","version":"0"}}}'
H=$(code "$BASE_URL/health"); echo "health $H"; [[ "$H" == 200 ]]
M=$(code "$BASE_URL/.well-known/agent-handshake.json"); echo "handshake manifest $M"; [[ "$M" == 200 ]]
# /handshake/mcp and /next/handshake/mcp both serve the deployed build (Caddyfile); the frozen
# 2.1.6 ACM4 instance stays at /acm4/*.
HS=$(code -X POST "$BASE_URL/next/handshake/mcp" -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' -d "$INIT"); echo "handshake initialize /next/handshake/mcp (no creds) $HS"; [[ "$HS" == 200 ]]
HS2=$(code -X POST "$BASE_URL/handshake/mcp" -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' -d "$INIT"); echo "handshake initialize /handshake/mcp (no creds) $HS2"; [[ "$HS2" == 200 ]]
A=$(code -X POST "$BASE_URL/mcp" -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' -d "$INIT"); echo "mcp without creds $A (expect 401)"; [[ "$A" == 401 ]]

if [[ -n "${CC_MCP_TOKEN:-}" ]]; then
  echo "--- clock gates G0 (surface checks; the guard probe spends 1 credit)"
  [[ -f packages/clock-sdk/dist/index.js ]] || npm run build -w @clockchain/core -w @clockchain/clock-sdk >/dev/null
  CC_LIVE_GATES=1 CC_MCP_URL="$BASE_URL/mcp" node --test --test-name-pattern 'G0\.[0-9]' packages/clock-sdk/test/gates-live.test.mjs
else
  echo "(set CC_MCP_TOKEN to also run the G0 clock gates; full suite: CC_LIVE_GATES=1 node --test packages/clock-sdk/test/gates-live.test.mjs)"
fi
echo "deployed $SHA (mode=$MODE)"
