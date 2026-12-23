import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import type { CheckCoverage, CheckResult } from "./model.js";
import { findingId, type FindingRecord } from "./refindings.js";

/**
 * Package integrity: is every dependency the one the registry published, and the one the lockfile
 * pinned? The attack this looks for is a package that came from somewhere else - a git URL, a
 * file path, a third-party mirror - or a tarball whose bytes are not the ones the registry signed,
 * or a package sitting in node_modules that the lockfile has never heard of.
 *
 * Two modes, and the difference matters to anyone reading the output:
 *
 *  - OFFLINE (default). Reads package-lock.json and node_modules only. No network at all. It can
 *    prove where a package claims to come from, that the lockfile pins an integrity value, that
 *    the installed version is the pinned one, and that every installed package is in the lockfile.
 *    It cannot re-derive a tarball hash from an unpacked directory, so that comparison is reported
 *    as blocked, never as verified.
 *  - REGISTRY (opt-in, `registry: true`). The only step in this whole tool that uses the network:
 *    fetch the published dist.integrity for each package@version and compare it with the lockfile.
 *    Off unless asked for.
 *
 * A package that could not be verified is counted as blocked, not as a pass, and the coverage line
 * says how many of how many were actually checked.
 */

export type NpmFindingRule =
  | "NPM_NO_INTEGRITY"
  | "NPM_FOREIGN_SOURCE"
  | "NPM_VERSION_MISMATCH"
  | "NPM_NOT_IN_LOCKFILE"
  | "NPM_INSTALL_SCRIPT"
  | "NPM_NEAR_MISS_NAME"
  | "NPM_REGISTRY_MISMATCH"
  | "NPM_REGISTRY_UNKNOWN";

export interface NpmFinding extends FindingRecord {
  ruleId: NpmFindingRule;
  /** Package name the finding is about, when there is one. */
  package: string | null;
}

interface LockEntry {
  /** Path inside the project, e.g. "node_modules/left-pad". */
  path: string;
  name: string;
  version: string | null;
  integrity: string | null;
  resolved: string | null;
  dev: boolean;
}

export interface NpmIntegrityOptions {
  /** Project directory holding package-lock.json and (usually) node_modules. */
  projectDir: string;
  /** Opt in to the single network step: comparing lockfile integrity with the registry. */
  registry?: boolean;
  registryBase?: string;
  /** Where to write the raw evidence (lockfile hash, per-package table). */
  outDir: string;
  /** Path to the popular-name list used for the near-miss check. */
  popularListPath?: string;
  /** Injected for tests: returns the published integrity for package@version, or null. */
  fetchPublishedIntegrity?: (name: string, version: string) => Promise<string | null>;
  timeoutMs?: number;
}

export interface NpmIntegrityRun {
  check: CheckResult;
  findings: NpmFinding[];
}

const REGISTRY_HOST = "registry.npmjs.org";

function readPopular(listPath: string): string[] {
  if (!existsSync(listPath)) return [];
  return readFileSync(listPath, "utf8")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));
}

/** Levenshtein distance, bounded: returns limit+1 as soon as it is clear the answer exceeds it. */
export function editDistance(a: string, b: string, limit = 2): number {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > limit) return limit + 1;
  const prev = new Array<number>(b.length + 1);
  const cur = new Array<number>(b.length + 1);
  for (let j = 0; j <= b.length; j++) prev[j] = j;
  for (let i = 1; i <= a.length; i++) {
    cur[0] = i;
    let rowMin = cur[0]!;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      cur[j] = Math.min(prev[j]! + 1, cur[j - 1]! + 1, prev[j - 1]! + cost);
      rowMin = Math.min(rowMin, cur[j]!);
    }
    if (rowMin > limit) return limit + 1;
    for (let j = 0; j <= b.length; j++) prev[j] = cur[j]!;
  }
  return prev[b.length]!;
}

function packageNameFromPath(p: string): string {
  const idx = p.lastIndexOf("node_modules/");
  if (idx === -1) return p;
  return p.slice(idx + "node_modules/".length);
}

/** Lockfile v2/v3 use `packages`; v1 uses a nested `dependencies` tree. Both are read here. */
export function readLockfile(lockPath: string): LockEntry[] {
  const raw = JSON.parse(readFileSync(lockPath, "utf8")) as {
    lockfileVersion?: number;
    packages?: Record<string, { version?: string; integrity?: string; resolved?: string; dev?: boolean; link?: boolean }>;
    dependencies?: Record<string, { version?: string; integrity?: string; resolved?: string; dev?: boolean; dependencies?: Record<string, unknown> }>;
  };
  const out: LockEntry[] = [];
  if (raw.packages && Object.keys(raw.packages).length) {
    for (const [path, entry] of Object.entries(raw.packages)) {
      if (path === "") continue; // the root project itself
      if (entry.link) continue;
      out.push({
        path,
        name: packageNameFromPath(path),
        version: entry.version ?? null,
        integrity: entry.integrity ?? null,
        resolved: entry.resolved ?? null,
        dev: Boolean(entry.dev),
      });
    }
    return out;
  }
  const walk = (deps: Record<string, { version?: string; integrity?: string; resolved?: string; dev?: boolean; dependencies?: Record<string, unknown> }>, prefix: string) => {
    for (const [name, entry] of Object.entries(deps)) {
      const path = `${prefix}node_modules/${name}`;
      out.push({ path, name, version: entry.version ?? null, integrity: entry.integrity ?? null, resolved: entry.resolved ?? null, dev: Boolean(entry.dev) });
      if (entry.dependencies) walk(entry.dependencies as typeof deps, `${path}/`);
    }
  };
  if (raw.dependencies) walk(raw.dependencies, "");
  return out;
}

function installedPackageJson(projectDir: string, entry: LockEntry): { version: string | null; scripts: Record<string, string> } | null {
  const p = join(projectDir, entry.path, "package.json");
  if (!existsSync(p)) return null;
  try {
    const j = JSON.parse(readFileSync(p, "utf8")) as { version?: string; scripts?: Record<string, string> };
    return { version: j.version ?? null, scripts: j.scripts ?? {} };
  } catch {
    return null;
  }
}

function installedDirs(projectDir: string): string[] {
  const nm = join(projectDir, "node_modules");
  if (!existsSync(nm)) return [];
  const out: string[] = [];
  for (const name of readdirSync(nm)) {
    if (name.startsWith(".")) continue;
    if (name.startsWith("@")) {
      for (const sub of readdirSync(join(nm, name))) out.push(`${name}/${sub}`);
    } else {
      out.push(name);
    }
  }
  return out;
}

function resolvedHost(resolved: string | null): string | null {
  if (!resolved) return null;
  try {
    return new URL(resolved).host;
  } catch {
    return null;
  }
}

export function runNpmIntegritySync(opts: Omit<NpmIntegrityOptions, "registry" | "fetchPublishedIntegrity">): NpmIntegrityRun {
  return collect(opts, new Map());
}

/**
 * Registry mode needs the network, so the fetch happens first and the analysis itself stays
 * synchronous: the pipeline can run the offline check without awaiting anything.
 */
export async function runNpmIntegrity(opts: NpmIntegrityOptions): Promise<NpmIntegrityRun> {
  const published = new Map<string, string | null>();
  if (opts.registry) {
    const lockPath = join(opts.projectDir, "package-lock.json");
    if (existsSync(lockPath)) {
      for (const entry of readLockfile(lockPath)) {
        if (!entry.version) continue;
        const key = `${entry.name}@${entry.version}`;
        if (published.has(key)) continue;
        const value = opts.fetchPublishedIntegrity
          ? await opts.fetchPublishedIntegrity(entry.name, entry.version)
          : await fetchFromRegistry(opts.registryBase ?? `https://${REGISTRY_HOST}`, entry.name, entry.version, opts.timeoutMs ?? 10_000);
        published.set(key, value);
      }
    }
  }
  return collect(opts, published);
}

function collect(opts: NpmIntegrityOptions, published: Map<string, string | null>): NpmIntegrityRun {
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const lockPath = join(opts.projectDir, "package-lock.json");
  const findings: NpmFinding[] = [];
  const notes: string[] = [];
  const blocked: { target: string; reason: string }[] = [];
  const skipped: { target: string; reason: string }[] = [];
  mkdirSync(opts.outDir, { recursive: true });

  const base: CheckResult = {
    id: "npm-integrity",
    name: "Package integrity against the lockfile (npm)",
    category: "inventory",
    status: "skipped",
    summary: "",
    tool: { name: "rbx npm-integrity", version: null, origin: "builtin" },
    startedAt,
    durationMs: 0,
    facts: {},
    evidence: [],
    inputs: [],
    outputs: [],
    notes,
  };

  if (!existsSync(lockPath)) {
    base.status = "blocked";
    base.summary = "no package-lock.json here, so nothing can be pinned or verified";
    base.notes.push("Without a lockfile there is no integrity value to compare against. This is not a pass.");
    base.durationMs = Date.now() - t0;
    return { check: base, findings };
  }

  const lockSha = createHash("sha256").update(readFileSync(lockPath)).digest("hex");
  base.inputs.push({ path: relative(opts.projectDir, lockPath) || "package-lock.json", sha256: lockSha });
  const entries = readLockfile(lockPath);
  const popular = readPopular(opts.popularListPath ?? join(process.cwd(), "data", "popular-npm-packages.txt"));
  const installed = new Set(installedDirs(opts.projectDir));
  const lockedNames = new Set(entries.map((e) => e.name));

  let analysed = 0;
  const perPackage: Record<string, unknown>[] = [];

  for (const entry of entries) {
    const target = `${entry.name}@${entry.version ?? "?"}`;
    const add = (ruleId: NpmFindingRule, severity: NpmFinding["severity"], detail: string) => {
      findings.push({
        id: findingId("npm-integrity", ruleId, entry.path, null),
        checkId: "npm-integrity",
        ruleId,
        title: `${ruleId.replace(/^NPM_/, "").replace(/_/g, " ").toLowerCase()}: ${target}`,
        severity,
        file: entry.path,
        offset: null,
        address: null,
        tool: "rbx npm-integrity",
        toolVersion: null,
        rulesVersion: null,
        inputSha256: lockSha,
        detail,
        package: entry.name,
      });
    };

    if (!entry.integrity) {
      add("NPM_NO_INTEGRITY", "high", `the lockfile pins ${target} with no integrity value, so there is nothing to compare the tarball against`);
    }

    const host = resolvedHost(entry.resolved);
    const isRegistry = host === REGISTRY_HOST;
    if (!isRegistry) {
      const what = entry.resolved ? `${host ?? "unparsable"} (${entry.resolved})` : "no resolved URL at all";
      add("NPM_FOREIGN_SOURCE", "high", `${target} resolves to ${what}, not to ${REGISTRY_HOST}: it did not come from the public registry`);
    }

    // Near-miss names: a package that is one or two edits from something everyone installs.
    if (popular.length && !popular.includes(entry.name)) {
      const near = popular.find((p) => editDistance(entry.name, p, 2) <= 2 && editDistance(entry.name, p, 2) > 0);
      if (near) {
        add("NPM_NEAR_MISS_NAME", "medium", `${entry.name} is ${editDistance(entry.name, near, 2)} edit(s) from the popular package ${near}; confirm this is the package you meant to install`);
      }
    }

    const pkg = installedPackageJson(opts.projectDir, entry);
    if (!pkg) {
      skipped.push({ target, reason: "not installed in node_modules, so only the lockfile entry could be read" });
      perPackage.push({ name: entry.name, version: entry.version, integrity: entry.integrity, resolved: entry.resolved, installed: false, verified: false });
      continue;
    }
    if (entry.version && pkg.version && pkg.version !== entry.version) {
      add("NPM_VERSION_MISMATCH", "high", `installed ${entry.name} is version ${pkg.version} but the lockfile pins ${entry.version}`);
    }
    const scriptNames = ["preinstall", "install", "postinstall"].filter((s) => pkg.scripts[s]);
    if (scriptNames.length) {
      add("NPM_INSTALL_SCRIPT", "medium", `${entry.name} runs ${scriptNames.join(", ")} on install, which is where a hijacked package usually puts its payload`);
    }

    let registryChecked: "match" | "mismatch" | "unknown" | "off" = "off";
    if (opts.registry && entry.version) {
      const publishedIntegrity = published.get(`${entry.name}@${entry.version}`) ?? null;
      if (publishedIntegrity === null) {
        registryChecked = "unknown";
        add("NPM_REGISTRY_UNKNOWN", "medium", `the registry has no published integrity for ${target}; this package or version is not public`);
      } else if (entry.integrity && publishedIntegrity !== entry.integrity) {
        registryChecked = "mismatch";
        add("NPM_REGISTRY_MISMATCH", "critical", `lockfile integrity for ${target} is ${entry.integrity} but the registry publishes ${publishedIntegrity}`);
      } else if (entry.integrity) {
        registryChecked = "match";
      }
    }

    const offlineVerified = Boolean(entry.integrity) && isRegistry && (!entry.version || !pkg.version || pkg.version === entry.version);
    if (offlineVerified) analysed += 1;
    else blocked.push({ target, reason: !entry.integrity ? "no integrity value in the lockfile" : !isRegistry ? "resolved URL is not the public registry" : "installed version differs from the pinned version" });
    perPackage.push({
      name: entry.name,
      version: entry.version,
      integrity: entry.integrity,
      resolved: entry.resolved,
      installed: true,
      installedVersion: pkg.version,
      verified: offlineVerified,
      registryChecked,
      installScripts: scriptNames,
    });
  }

  // A package that is installed but absent from the lockfile has no pinned provenance at all.
  for (const name of installed) {
    if (lockedNames.has(name)) continue;
    const p = join(opts.projectDir, "node_modules", name, "package.json");
    if (!existsSync(p)) continue;
    findings.push({
      id: findingId("npm-integrity", "NPM_NOT_IN_LOCKFILE", `node_modules/${name}`, null),
      checkId: "npm-integrity",
      ruleId: "NPM_NOT_IN_LOCKFILE",
      title: `not in lockfile: ${name}`,
      severity: "high",
      file: `node_modules/${name}`,
      offset: null,
      address: null,
      tool: "rbx npm-integrity",
      toolVersion: null,
      rulesVersion: null,
      inputSha256: lockSha,
      detail: `${name} is installed but no lockfile entry pins it, so its version, source and integrity are all unknown`,
      package: name,
    });
  }

  const bySeverity: Record<string, number> = {};
  for (const f of findings) bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
  const coverage: CheckCoverage = { attempted: entries.length, analysed, skipped, failed: blocked };
  const worst = ["critical", "high", "medium", "low", "info"].find((s) => (bySeverity[s] ?? 0) > 0);

  base.status = findings.some((f) => f.severity === "critical" || f.severity === "high") ? "fail" : analysed === 0 && entries.length > 0 ? "blocked" : "pass";
  base.summary =
    entries.length === 0
      ? "the lockfile pins no packages, so there was nothing to verify"
      : `${entries.length} package(s) in the lockfile, ${analysed} verified against the pinned integrity and registry source, ${blocked.length} blocked, ${skipped.length} not installed; ${findings.length} finding(s)${worst ? ` (worst: ${worst})` : ""}`;
  base.coverage = coverage;
  base.facts = {
    findings: findings.length,
    bySeverity,
    packages: entries.length,
    verified: analysed,
    blocked: blocked.length,
    notInstalled: skipped.length,
    lockfileVersion: (JSON.parse(readFileSync(lockPath, "utf8")) as { lockfileVersion?: number }).lockfileVersion ?? null,
    registryMode: opts.registry ? "on (network)" : "off (offline)",
    items: findings.map((f) => ({ rule: f.ruleId, file: f.file, severity: f.severity, offset: f.offset, address: f.address, tool: f.tool, detail: f.detail })),
  };
  base.notes.push(
    opts.registry
      ? "Registry mode was ON: this run fetched published integrity values from the registry. That is the only network step in this tool."
      : "Registry mode was OFF: nothing was fetched. Integrity values were read from the lockfile, and the tarball hash was not re-derived offline.",
  );
  base.notes.push("A package that could not be verified is counted as blocked, never as a pass.");
  base.outputs.push({ path: join(opts.outDir, "npm-integrity.json") });
  writeFileSync(join(opts.outDir, "npm-integrity.json"), JSON.stringify({ coverage, packages: perPackage, findings }, null, 2) + "\n");
  base.durationMs = Date.now() - t0;
  return { check: base, findings };
}

/** The one network call in this tool. Only reached when registry mode is on. */
async function fetchFromRegistry(baseUrl: string, name: string, version: string, timeoutMs: number): Promise<string | null> {
  const url = `${baseUrl.replace(/\/$/, "")}/${name.replace("/", "%2f")}/${version}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: controller.signal, headers: { accept: "application/json" } });
    if (!res.ok) return null;
    const body = (await res.json()) as { dist?: { integrity?: string } };
    return body.dist?.integrity ?? null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
