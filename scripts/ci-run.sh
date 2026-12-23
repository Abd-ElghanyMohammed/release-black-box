#!/usr/bin/env bash
# Run Release Black Box the way CI runs it, on two real public images.
#
#   scripts/ci-run.sh [candidate-image] [baseline-image]
#
# Defaults: candidate alpine:3.20, baseline alpine:3.19. Docker is used only to export the
# images with `docker save`; nothing is run from them and no registry credential is needed.
#
# Environment:
#   RBX_ARCHIVE, RBX_ARCHIVE_BASELINE   use local archives instead of pulling (no Docker needed)
#   RBX_TOOLS                           directory holding syft/grype/conftest/gitleaks
#   RBX_OUT                             output directory (default reports/ci)
#   FAIL_ON_BLOCK=1                     exit non-zero when the gate decision is "block"
#
# The exit code is 0 when the evidence was produced, whatever the gate decided, unless
# FAIL_ON_BLOCK=1 is set. A gate that blocks is a result, not a crash - CI should say which.
set -euo pipefail

CANDIDATE_IMAGE="${1:-${RBX_IMAGE:-alpine:3.20}}"
BASELINE_IMAGE="${2:-${RBX_IMAGE_BASELINE:-alpine:3.19}}"
OUT="${RBX_OUT:-reports/ci}"
TOOLS="${RBX_TOOLS:-tools/bin}"
SERVICE="${RBX_SERVICE:-$(basename "${CANDIDATE_IMAGE%%:*}")}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

say() { printf '%s\n' "$*"; }
fail() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

command -v node >/dev/null 2>&1 || fail "node is not installed (need 20 or newer)"
[ -f dist/src/cli.js ] || fail "dist/src/cli.js is missing - run: npm install && npm run build"

mkdir -p "$OUT"

# --- 1. get the archives -------------------------------------------------------------
if [ -n "${RBX_ARCHIVE:-}" ] && [ -n "${RBX_ARCHIVE_BASELINE:-}" ]; then
  say "Using local archives (no Docker, no network)."
  cp "$RBX_ARCHIVE_BASELINE" "$OUT/baseline.tar"
  cp "$RBX_ARCHIVE" "$OUT/candidate.tar"
else
  command -v docker >/dev/null 2>&1 || fail "docker is not installed; set RBX_ARCHIVE and RBX_ARCHIVE_BASELINE to use local archives instead"
  docker info >/dev/null 2>&1 || fail "docker is installed but its daemon is not reachable"
  say "Exporting $BASELINE_IMAGE and $CANDIDATE_IMAGE with docker save (nothing is run from them)."
  docker pull -q "$BASELINE_IMAGE" >/dev/null
  docker pull -q "$CANDIDATE_IMAGE" >/dev/null
  docker save -o "$OUT/baseline.tar" "$BASELINE_IMAGE"
  docker save -o "$OUT/candidate.tar" "$CANDIDATE_IMAGE"
fi

# --- 2. inspect the baseline, then the candidate against it ---------------------------
say "Inspecting the baseline: $BASELINE_IMAGE"
# `checks` exits 2 when the artifact is blocked. That is a result, not a crash, so accept it
# and fail only on anything else.
set +e
node dist/src/cli.js checks "$OUT/baseline.tar" \
  --service "$SERVICE" --out "$OUT/checks" --records "$OUT/records" \
  --tools "$TOOLS" --policies policies > "$OUT/baseline.log" 2>&1
BASELINE_STATUS=$?
set -e
[ "$BASELINE_STATUS" -le 2 ] || { cat "$OUT/baseline.log"; fail "the baseline checks did not complete (exit $BASELINE_STATUS)"; }
[ "$BASELINE_STATUS" = "2" ] && say "  (the baseline is blocked by policy - exit code 2 - and the evidence was still written)"

BASELINE_ID="$(node -e '
  const fs = require("node:fs");
  const dir = process.argv[1];
  const files = fs.readdirSync(dir).filter((f) => f.endsWith(".json"));
  const recs = files.map((f) => JSON.parse(fs.readFileSync(dir + "/" + f, "utf8")));
  const base = recs.find((r) => !r.baselineImageId);
  process.stdout.write(base ? base.imageId : "");
' "$OUT/records")"
[ -n "$BASELINE_ID" ] || fail "could not read the baseline record from $OUT/records"
say "  baseline image: $BASELINE_ID"

say "Inspecting the candidate: $CANDIDATE_IMAGE"
set +e
node dist/src/cli.js checks "$OUT/candidate.tar" \
  --service "$SERVICE" --out "$OUT/checks" --records "$OUT/records" --baseline "$BASELINE_ID" \
  --tools "$TOOLS" --policies policies --json > "$OUT/checks.json" 2>"$OUT/candidate.err"
CANDIDATE_STATUS=$?
set -e
[ "$CANDIDATE_STATUS" -le 2 ] || { cat "$OUT/candidate.err"; fail "the candidate checks did not complete (exit $CANDIDATE_STATUS)"; }

CANDIDATE_ID="$(node -e '
  const j = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"));
  process.stdout.write(j.record.imageId);
' "$OUT/checks.json")"
say "  candidate image: $CANDIDATE_ID"

# --- 3. record the deployment intent and build the dashboard -------------------------
node dist/src/cli.js deploy staging "$CANDIDATE_ID" --ledger "$OUT/deployments.json" \
  --note "recorded by scripts/ci-run.sh" >/dev/null

node dist/src/cli.js dashboard \
  --records "$OUT/records" --checks "$OUT/checks" --vulns "$OUT/vulns" --secrets "$OUT/secrets" \
  --ledger "$OUT/deployments.json" --out "$OUT/dashboard.html" >/dev/null

# --- 4. summarise, the way a CI job page should ---------------------------------------
SUMMARY="$(node -e '
  const fs = require("node:fs");
  const j = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  const lines = [];
  lines.push(`service: ${j.record.service}`);
  lines.push(`image:   ${j.record.imageId}`);
  lines.push(`checks:  ${j.checks.map((c) => `${c.id}:${c.status}`).join(" ")}`);
  for (const c of j.checks) {
    if (c.status === "blocked" || c.status === "absent") lines.push(`  not a pass: ${c.id} is ${c.status} - ${c.summary}`);
  }
  for (const d of j.denies ?? []) lines.push(`  denied: ${d}`);
  for (const w of j.warns ?? []) lines.push(`  warning: ${w}`);
  const cmp = j.comparison;
  lines.push(`decision: ${cmp ? cmp.verdict : "no baseline comparison"}`);
  process.stdout.write(lines.join("\n"));
' "$OUT/checks.json")"

say ""
say "$SUMMARY"
say ""
say "Dashboard: $OUT/dashboard.html"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "## Release Black Box"
    echo ""
    echo '```'
    echo "$SUMMARY"
    echo '```'
    echo ""
    echo "The dashboard is attached to this run as an artifact (\`release-evidence\`)."
  } >> "$GITHUB_STEP_SUMMARY"
fi

DECISION="$(node -e '
  const j = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"));
  process.stdout.write(String(j.comparison?.verdict ?? "review"));
' "$OUT/checks.json")"

if [ "${FAIL_ON_BLOCK:-0}" = "1" ] && [ "$DECISION" = "blocking" ]; then
  say "Gate decision is block and FAIL_ON_BLOCK=1, so this job fails. The evidence above is still valid."
  exit 2
fi
exit 0
