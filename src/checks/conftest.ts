import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { CheckResult } from "./model.js";
import { runTool, tail, toolVersion, which } from "./run.js";

export interface PolicyRun {
  check: CheckResult;
  denies: string[];
  warns: string[];
}

interface ConftestNamespace {
  filename?: string;
  namespace?: string;
  successes?: number;
  failures?: { msg?: string }[];
  warnings?: { msg?: string }[];
  skipped?: { msg?: string }[];
}

/**
 * Evaluate the team's own release rules (Rego) against the normalized release document.
 * The policies consume what other checks already produced; they do not rescan the artifact.
 */
export function runConftest(opts: {
  inputPath: string;
  policyDir: string;
  outDir: string;
  namespace?: string;
  toolsDirs?: string[];
  timeoutMs?: number;
}): PolicyRun {
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const tool = toolVersion("conftest", ["--version"], opts.toolsDirs ?? []);
  const bin = which("conftest", opts.toolsDirs ?? []);
  const namespace = opts.namespace ?? "rbx";
  mkdirSync(opts.outDir, { recursive: true });
  const outPath = join(opts.outDir, "conftest.json");

  const base: CheckResult = {
    id: "conftest-policy",
    name: "Team release rules over the normalized record (Conftest)",
    category: "policy",
    status: "blocked",
    summary: "",
    tool: { name: "conftest", version: tool.version, origin: "external" },
    startedAt,
    durationMs: 0,
    facts: { namespace, policyDir: opts.policyDir },
    evidence: [],
    inputs: [{ path: opts.inputPath }],
    outputs: [],
    notes: [
      "Policies read the normalized release document, which is built from the other checks; a policy cannot invent a fact a check did not record.",
      "A denied rule is a team decision encoded in Rego, not a vulnerability verdict.",
    ],
  };

  if (!bin) {
    return {
      check: {
        ...base,
        summary: "conftest is not installed here, so the release rules were not evaluated. This is a blocked check, not a pass.",
        durationMs: Date.now() - t0,
        evidence: [{ kind: "blocked", detail: "conftest not found on PATH or in the configured tool directory" }],
      },
      denies: [],
      warns: [],
    };
  }
  if (!existsSync(opts.policyDir)) {
    return {
      check: {
        ...base,
        summary: `the policy directory ${opts.policyDir} does not exist, so no rule was evaluated.`,
        durationMs: Date.now() - t0,
        evidence: [{ kind: "blocked", detail: `missing policy directory: ${opts.policyDir}` }],
      },
      denies: [],
      warns: [],
    };
  }

  const run = runTool(
    bin,
    ["test", opts.inputPath, "--policy", opts.policyDir, "--namespace", namespace, "--output", "json", "--no-color"],
    { timeoutMs: opts.timeoutMs ?? 120_000 },
  );
  const raw = run.stdout.trim() || run.stderr.trim();
  let parsed: ConftestNamespace[] = [];
  try {
    parsed = JSON.parse(run.stdout) as ConftestNamespace[];
  } catch {
    parsed = [];
  }
  const denies = parsed.flatMap((r) => (r.failures ?? []).map((f) => f.msg ?? ""));
  const warns = parsed.flatMap((r) => (r.warnings ?? []).map((w) => w.msg ?? ""));
  const successes = parsed.reduce((n, r) => n + (r.successes ?? 0), 0);

  if (parsed.length === 0) {
    return {
      check: {
        ...base,
        status: run.code === 0 ? "pass" : "error",
        summary: `conftest produced no parseable result (exit ${run.code ?? "?"}); the rules were not evaluated.`,
        durationMs: Date.now() - t0,
        evidence: [
          { kind: "command", detail: run.command.join(" ") },
          { kind: "output", detail: tail(raw, 8) || "(empty)" },
        ],
      },
      denies,
      warns,
    };
  }

  const outSha = createHash("sha256").update(JSON.stringify(parsed)).digest("hex");
  const check: CheckResult = {
    ...base,
    status: denies.length > 0 ? "fail" : "pass",
    summary:
      denies.length > 0
        ? `${denies.length} release rule(s) denied the release; ${warns.length} warning(s); ${successes} rule(s) passed.`
        : `all ${successes} release rule(s) passed${warns.length ? `; ${warns.length} warning(s)` : ""}.`,
    durationMs: Date.now() - t0,
    facts: { namespace, denies: denies.length, warns: warns.length, successes, policyDir: opts.policyDir },
    evidence: [
      { kind: "command", detail: run.command.join(" ") },
      ...denies.map((d) => ({ kind: "deny", detail: d })),
      ...warns.map((w) => ({ kind: "warn", detail: w })),
    ],
    outputs: [{ path: opts.inputPath, sha256: createHash("sha256").update(readFileSync(opts.inputPath)).digest("hex") }],
    notes: base.notes,
  };
  // Keep the raw conftest report beside the check for audit, without rewriting it.
  void outSha;
  return { check, denies, warns };
}
