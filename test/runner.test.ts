import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { buildFixtures } from "../src/fixtures.js";

/**
 * The Windows/macOS/Linux entry point is a thin wrapper around the same Node code. These tests
 * exercise it exactly as a person would: `node scripts/rbx.mjs <command>`.
 */

const root = resolve(import.meta.dirname, "..", "..");
const runner = join(root, "scripts", "rbx.mjs");

function rbx(args: string[], env: Record<string, string> = {}) {
  return spawnSync(process.execPath, [runner, ...args], { encoding: "utf8", cwd: root, env: { ...process.env, ...env } });
}

test("doctor reports the environment as machine-readable JSON", () => {
  const run = rbx(["doctor", "--json"]);
  assert.equal(run.status, 0, run.stderr);
  const report = JSON.parse(run.stdout) as { node: string; docker: string; tools: Record<string, { state: string }>; built: boolean };
  assert.match(report.node, /^\d+\./);
  assert.equal(report.built, true);
  assert.ok(report.docker.length > 0);
  for (const name of ["syft", "grype", "conftest", "gitleaks"]) {
    assert.ok(report.tools[name], `${name} missing from doctor output`);
    assert.match(report.tools[name].state, /^(ok|blocked)/);
  }
});

test("a missing tool is reported as blocked, never as ok", () => {
  const run = rbx(["doctor", "--json"], { PATH: process.env.PATH ?? "", RBX_TOOLS: join(tmpdir(), "definitely-not-here") });
  const report = JSON.parse(run.stdout) as { tools: Record<string, { state: string }> };
  assert.match(report.tools.syft.state, /^blocked/);
});

test("inspect reads an archive through the wrapper and stores a record", () => {
  const dir = mkdtempSync(join(tmpdir(), "rbx-runner-"));
  const fixtures = buildFixtures(join(dir, "fixtures"));
  const out = join(dir, "reports");
  const run = rbx(["inspect", fixtures.b, "--service", "checkout-api", "--records", join(out, "records")]);
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /inspected checkout-api-b\.tar/);
  assert.match(run.stdout, /user\s+root \(root\)/);
  const recordDir = join(out, "records");
  assert.ok(existsSync(recordDir));
  // The image id is derived from the fixture bytes, so assert the stored record is for the
  // archive that was inspected rather than pinning a digest that changes with any fixture edit.
  const stored = JSON.parse(readFileSync(join(run.stdout.match(/record\s+(\S+)/)?.[1] ?? "/dev/null"), "utf8"));
  assert.match(stored.imageId, /^sha256:[0-9a-f]{64}$/);
  assert.match(run.stdout, new RegExp(stored.imageId.slice(7, 19)));
});

test("save-image without Docker explains the fallback instead of pretending", { skip: spawnSync("docker", ["--version"]).status === 0 }, () => {
  const run = rbx(["save-image", "nginx:1.27"]);
  assert.equal(run.status, 1);
  assert.match(run.stdout, /Docker is not installed/);
  assert.match(run.stdout, /docker save/);
});

test("no command prints usage and exits non-zero", () => {
  const run = rbx([]);
  assert.equal(run.status, 1);
  assert.match(run.stdout, /doctor/);
  assert.match(run.stdout, /save-image/);
});

test("the Windows entry point installs what is missing instead of only explaining it", () => {
  const cmd = readFileSync(join(root, "run.cmd"), "utf8");
  const ps1 = readFileSync(join(root, "run.ps1"), "utf8");
  // Detection with a clear message.
  assert.match(cmd, /nodejs\.org\/en\/download/);
  assert.match(cmd, /process\.versions\.node/);
  // ... and then action: winget, non-interactive, with the agreements pre-accepted.
  assert.match(cmd, /winget install --id %~2 --accept-package-agreements --accept-source-agreements/);
  assert.match(cmd, /call :offer_install "Node\.js 20 or newer" "OpenJS\.NodeJS\.LTS"/);
  assert.match(cmd, /call :offer_install "Python 3[^"]*" "Python\.Python\.3\.12"/);
  // One question, defaulting to yes, so a double-click with nobody watching still installs.
  assert.match(cmd, /Install it now with winget\? \[Y\/n\]/);
  // A fresh install has to be usable in the same window: PATH is re-read from the registry.
  assert.match(cmd, /reg query "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"/);
  assert.match(cmd, /reg query "HKCU\\Environment"/);
  assert.match(cmd, /ProgramFiles%\\nodejs/);
  // Unattended flow, then something to look at.
  assert.match(cmd, /scripts\\rbx\.mjs" repack/);
  assert.match(cmd, /scripts\\rbx\.mjs" demo/);
  assert.match(cmd, /scripts\\rbx\.mjs" pipeline/);
  assert.match(cmd, /start "" "%TARGET%"/);
  // Explicit commands still work, and batch files must be CRLF or cmd.exe mangles labels.
  assert.match(cmd, /scripts\\rbx\.mjs" %\*/);
  assert.ok(cmd.includes("\r\n"), "run.cmd must use CRLF line endings");
  assert.match(ps1, /Set-ExecutionPolicy -Scope CurrentUser/);
  assert.match(ps1, /double-click run\.cmd/i);
});

test("the runner offers the RE pack install and prints the first-run checklist", () => {
  const runner = readFileSync(join(root, "scripts", "rbx.mjs"), "utf8");
  assert.match(runner, /case "repack"/);
  assert.match(runner, /A good first run shows three things/);
  assert.match(runner, /malcontent is not part of this/);
});

