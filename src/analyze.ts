import type { ConfigFacts, ReleaseRecord, PackageFacts } from "./model.js";
import { shortId } from "./model.js";

export type Severity = "blocking" | "advisory" | "info";

export interface Evidence {
  kind: string;
  detail: string;
}

export interface Finding {
  rule: string;
  severity: Severity;
  title: string;
  detail: string;
  evidence: Evidence[];
}

export interface PackageChange {
  name: string;
  ecosystem: string;
  from?: string;
  to?: string;
  evidence: Evidence[];
}

export interface Comparison {
  baseline: { imageId: string; service: string; sourceRevision: string | null };
  candidate: { imageId: string; service: string; sourceRevision: string | null };
  sameImage: boolean;
  user: { baseline: string; candidate: string; changed: boolean; rootDefault: boolean };
  envChanges: { added: string[]; removed: string[]; changed: string[] };
  entrypointChanged: boolean;
  packages: { added: PackageChange[]; removed: PackageChange[]; versionChanged: PackageChange[] };
  files: { added: { path: string; layer: number }[]; removed: { path: string; layer: number }[]; modified: { path: string; layer: number }[]; addedCount: number; removedCount: number; modifiedCount: number };
  findings: Finding[];
  verdict: "clean" | "attention" | "blocking";
  exitCode: 0 | 2;
}

function envDiff(a: Record<string, string>, b: Record<string, string>): Comparison["envChanges"] {
  const added: string[] = [];
  const removed: string[] = [];
  const changed: string[] = [];
  for (const key of Object.keys(b)) {
    if (!(key in a)) added.push(key);
    else if (a[key] !== b[key]) changed.push(key);
  }
  for (const key of Object.keys(a)) if (!(key in b)) removed.push(key);
  return { added: added.sort(), removed: removed.sort(), changed: changed.sort() };
}

function pkgMap(record: ReleaseRecord): Map<string, PackageFacts> {
  const m = new Map<string, PackageFacts>();
  for (const p of record.inventory.packages) m.set(`${p.ecosystem}|${p.name}`, p);
  return m;
}

function pkgEvidence(p: PackageFacts): Evidence[] {
  const ev: Evidence[] = [
    { kind: "declaration", detail: `${p.declaringFile} (layer ${p.declaringLayer}) declares ${p.name}@${p.version}` },
  ];
  for (const f of p.files.slice(0, 4)) ev.push({ kind: "file", detail: `${f.path} added by layer ${f.layer}` });
  return ev;
}

function diffFiles(base: ReleaseRecord, cand: ReleaseRecord): Comparison["files"] {
  const b = new Map(base.files.map((f) => [f.path, f]));
  const c = new Map(cand.files.map((f) => [f.path, f]));
  const added: { path: string; layer: number }[] = [];
  const removed: { path: string; layer: number }[] = [];
  const modified: { path: string; layer: number }[] = [];
  for (const [path, f] of c) {
    const old = b.get(path);
    if (!old) added.push({ path, layer: f.layer });
    else if (old.sha256 !== f.sha256) modified.push({ path, layer: f.layer });
  }
  for (const [path, f] of b) if (!c.has(path)) removed.push({ path, layer: f.layer });
  const byPath = (x: { path: string }, y: { path: string }) => x.path.localeCompare(y.path);
  return {
    added: added.sort(byPath),
    removed: removed.sort(byPath),
    modified: modified.sort(byPath),
    addedCount: added.length,
    removedCount: removed.length,
    modifiedCount: modified.length,
  };
}

export function compareRecords(base: ReleaseRecord, cand: ReleaseRecord): Comparison {
  const bPkgs = pkgMap(base);
  const cPkgs = pkgMap(cand);
  const added: PackageChange[] = [];
  const removed: PackageChange[] = [];
  const versionChanged: PackageChange[] = [];
  for (const [key, p] of cPkgs) {
    const old = bPkgs.get(key);
    if (!old) added.push({ name: p.name, ecosystem: p.ecosystem, to: p.version, evidence: pkgEvidence(p) });
    else if (old.version !== p.version) {
      versionChanged.push({
        name: p.name,
        ecosystem: p.ecosystem,
        from: old.version,
        to: p.version,
        evidence: [...pkgEvidence(p), { kind: "baseline", detail: `baseline declares ${p.name}@${old.version} in ${old.declaringFile} (layer ${old.declaringLayer})` }],
      });
    }
  }
  for (const [key, p] of bPkgs) {
    if (!cPkgs.has(key)) {
      removed.push({
        name: p.name,
        ecosystem: p.ecosystem,
        from: p.version,
        evidence: [{ kind: "absence", detail: `${p.name}@${p.version} declared in baseline ${p.declaringFile} (layer ${p.declaringLayer}) is absent from the candidate inventory` }],
      });
    }
  }
  added.sort((a, b) => a.name.localeCompare(b.name));
  removed.sort((a, b) => a.name.localeCompare(b.name));
  versionChanged.sort((a, b) => a.name.localeCompare(b.name));

  const envChanges = envDiff(base.config.env, cand.config.env);
  const entrypointChanged =
    base.config.entrypoint.join(" ") !== cand.config.entrypoint.join(" ") || base.config.cmd.join(" ") !== cand.config.cmd.join(" ");
  const userChanged = base.config.defaultUser !== cand.config.defaultUser;
  const rootDefault = cand.config.userIsRoot;

  const files = diffFiles(base, cand);
  const findings: Finding[] = [];
  const cfg = (f: ConfigFacts) => (f.defaultUser === "" ? "<implicit root>" : f.defaultUser);

  if (rootDefault && !base.config.userIsRoot) {
    findings.push({
      rule: "RBX-IDENTITY-ROOT",
      severity: "blocking",
      title: "Default runtime identity regressed to root",
      detail: `Configured default user changed from "${cfg(base.config)}" to "${cfg(cand.config)}". This is the image config default; a deployment override could differ and is not checked here.`,
      evidence: [
        { kind: "config", detail: `baseline config.User = ${JSON.stringify(base.config.defaultUser)}` },
        { kind: "config", detail: `candidate config.User = ${JSON.stringify(cand.config.defaultUser)} (${cand.config.userKind})` },
        { kind: "image", detail: `baseline ${base.imageId} -> candidate ${cand.imageId}` },
      ],
    });
  } else if (userChanged) {
    findings.push({
      rule: "RBX-IDENTITY-CHANGE",
      severity: "advisory",
      title: "Default runtime user changed",
      detail: `Configured default user changed from "${cfg(base.config)}" to "${cfg(cand.config)}".`,
      evidence: [
        { kind: "config", detail: `config.User ${JSON.stringify(base.config.defaultUser)} -> ${JSON.stringify(cand.config.defaultUser)}` },
      ],
    });
  }

  if (added.length) {
    findings.push({
      rule: "RBX-PKG-ADDED",
      severity: "advisory",
      title: `${added.length} package(s) not in the approved baseline`,
      detail: `Added: ${added.map((p) => `${p.name}@${p.to}`).join(", ")}. An added package is a review item, not proof of intent or vulnerability.`,
      evidence: added.flatMap((p) => p.evidence),
    });
  }
  if (versionChanged.length) {
    findings.push({
      rule: "RBX-PKG-VERSION",
      severity: "advisory",
      title: `${versionChanged.length} package version(s) changed`,
      detail: versionChanged.map((p) => `${p.name} ${p.from} -> ${p.to}`).join(", "),
      evidence: versionChanged.flatMap((p) => p.evidence),
    });
  }
  if (removed.length) {
    findings.push({
      rule: "RBX-PKG-REMOVED",
      severity: "advisory",
      title: `${removed.length} baseline package(s) missing`,
      detail: removed.map((p) => `${p.name}@${p.from}`).join(", "),
      evidence: removed.flatMap((p) => p.evidence),
    });
  }
  if (entrypointChanged) {
    findings.push({
      rule: "RBX-ENTRYPOINT-CHANGE",
      severity: "advisory",
      title: "Container entrypoint or command changed",
      detail: `entrypoint ${JSON.stringify(base.config.entrypoint)} -> ${JSON.stringify(cand.config.entrypoint)}; cmd ${JSON.stringify(base.config.cmd)} -> ${JSON.stringify(cand.config.cmd)}`,
      evidence: [{ kind: "config", detail: "config.Entrypoint / config.Cmd differ from the approved baseline" }],
    });
  }
  if (envChanges.added.length || envChanges.removed.length || envChanges.changed.length) {
    findings.push({
      rule: "RBX-ENV-CHANGE",
      severity: "info",
      title: "Environment defaults changed",
      detail: `added [${envChanges.added.join(", ")}], removed [${envChanges.removed.join(", ")}], changed [${envChanges.changed.join(", ")}] (names only; values not printed)`,
      evidence: [{ kind: "config", detail: "config.Env differs from the approved baseline" }],
    });
  }
  if (base.config.sourceRevision !== cand.config.sourceRevision) {
    findings.push({
      rule: "RBX-PROVENANCE-MISMATCH",
      severity: "info",
      title: "Source revision label differs from the approved baseline (expected for a new build; provenance verification is a separate check)",
      detail: `baseline revision ${base.config.sourceRevision ?? "<none>"} -> candidate ${cand.config.sourceRevision ?? "<none>"}`,
      evidence: [{ kind: "label", detail: "org.opencontainers.image.revision in the image config" }],
    });
  }
  if (files.addedCount || files.modifiedCount || files.removedCount) {
    const examples = [...files.added.map((f) => `+${f.path}`), ...files.modified.map((f) => `~${f.path}`), ...files.removed.map((f) => `-${f.path}`)].slice(0, 8);
    findings.push({
      rule: "RBX-FILES-CHANGED",
      severity: "info",
      title: `${files.addedCount} file(s) added, ${files.modifiedCount} modified, ${files.removedCount} removed relative to the baseline`,
      detail: `${examples.join(", ")}${examples.length < files.addedCount + files.modifiedCount + files.removedCount ? ", …" : ""} — every path is listed under file-level evidence.`,
      evidence: [
        { kind: "files", detail: `added ${files.addedCount}, modified ${files.modifiedCount}, removed ${files.removedCount}` },
      ],
    });
  }
  if (cand.inventory.packages.length === 0) {
    findings.push({
      rule: "RBX-NO-INVENTORY",
      severity: "advisory",
      title: "No package inventory could be built",
      detail: cand.inventory.notes.join("; ") || "no supported package source in the image filesystem",
      evidence: [{ kind: "inventory", detail: "sources: " + (cand.inventory.sources.map((s) => s.file).join(", ") || "none") }],
    });
  }

  const verdict: Comparison["verdict"] = findings.some((f) => f.severity === "blocking")
    ? "blocking"
    : findings.some((f) => f.severity === "advisory")
      ? "attention"
      : "clean";

  return {
    baseline: { imageId: base.imageId, service: base.service, sourceRevision: base.config.sourceRevision },
    candidate: { imageId: cand.imageId, service: cand.service, sourceRevision: cand.config.sourceRevision },
    sameImage: base.imageId === cand.imageId,
    user: { baseline: base.config.defaultUser, candidate: cand.config.defaultUser, changed: userChanged, rootDefault },
    envChanges,
    entrypointChanged,
    packages: { added, removed, versionChanged },
    files,
    findings,
    verdict,
    exitCode: verdict === "blocking" ? 2 : 0,
  };
}

/**
 * What the archive diff itself says, independent of scanner results. "No archive differences"
 * is reserved for artifacts that are identical in config, packages and files; anything else
 * is named as a difference even when nothing about it is blocking.
 */
export function diffLabel(cmp: Comparison): string {
  if (cmp.findings.some((f) => f.severity === "blocking")) return "Blocking archive difference";
  if (cmp.findings.some((f) => f.severity === "advisory")) return "Archive differences to review";
  const files = cmp.files.addedCount + cmp.files.modifiedCount + cmp.files.removedCount;
  const packages = cmp.packages.added.length + cmp.packages.removed.length + cmp.packages.versionChanged.length;
  if (files > 0 || packages > 0 || cmp.findings.length > 0 || cmp.envChanges.added.length + cmp.envChanges.removed.length + cmp.envChanges.changed.length > 0) {
    return "Differences, none blocking";
  }
  if (cmp.sameImage) return "Identical artifact";
  return "No archive differences";
}

export interface Deployment {
  environment: string;
  imageId: string;
  at: string;
  note?: string;
}

export interface EnvStatus {
  environment: string;
  imageId: string;
  deployedAt: string;
  note?: string;
  inspected: boolean;
  verdict: Comparison["verdict"] | "uninspected";
  /** The same label ladder the diff view uses, so an environment row can never say
   * "no archive differences" about an artifact that has differences. */
  archiveLabel: string;
  blocking: Finding[];
  advisoryCount: number;
  baselineImageId: string | null;
  remediation: {
    status: "verified" | "pending-rollout" | "unresolved" | "unknown" | "not-needed";
    detail: string;
    correctedImageId?: string;
  };
  reference: string;
}

/** Evaluate each environment's latest deployment against inspected records. */
export function evaluateEnvironments(
  deployments: Deployment[],
  records: Map<string, ReleaseRecord>,
  order: string[],
): EnvStatus[] {
  const envs = order.length ? order : [...new Set(deployments.map((d) => d.environment))];
  const out: EnvStatus[] = [];
  for (const environment of envs) {
    const history = deployments.filter((d) => d.environment === environment).sort((a, b) => a.at.localeCompare(b.at));
    const latest = history[history.length - 1];
    if (!latest) {
      out.push({
        environment,
        imageId: "",
        deployedAt: "",
        inspected: false,
        verdict: "uninspected",
        archiveLabel: "Not inspected (no deployment recorded)",
        blocking: [],
        advisoryCount: 0,
        baselineImageId: null,
        remediation: { status: "unknown", detail: "no deployment recorded for this environment" },
        reference: `env:${environment}`,
      });
      continue;
    }
    const record = records.get(latest.imageId);
    const base = record?.baselineImageId ? records.get(record.baselineImageId) : undefined;
    if (!record) {
      out.push({
        environment,
        imageId: latest.imageId,
        deployedAt: latest.at,
        note: latest.note,
        inspected: false,
        verdict: "uninspected",
        archiveLabel: "Not inspected (deployed image has no record)",
        blocking: [],
        advisoryCount: 0,
        baselineImageId: null,
        remediation: {
          status: "unknown",
          detail: `deployment record points at ${shortId(latest.imageId)}, which has no inspection record; nothing can be said about what is running`,
        },
        reference: `env:${environment}/${shortId(latest.imageId)}`,
      });
      continue;
    }
    if (!base) {
      out.push({
        environment,
        imageId: latest.imageId,
        deployedAt: latest.at,
        note: latest.note,
        inspected: true,
        verdict: "attention",
        archiveLabel: "Baseline missing, differences cannot be computed",
        blocking: [],
        advisoryCount: 1,
        baselineImageId: record.baselineImageId,
        remediation: {
          status: "unknown",
          detail: `no approved baseline record available for ${record.baselineImageId ? shortId(record.baselineImageId) : "<none>"}; comparison cannot be recomputed`,
        },
        reference: `env:${environment}/${shortId(latest.imageId)}`,
      });
      continue;
    }
    const cmp = compareRecords(base, record);
    const blocking = cmp.findings.filter((f) => f.severity === "blocking");
    let remediation: EnvStatus["remediation"];
    if (blocking.length > 0) {
      const corrected = [...records.values()]
        .filter(
          (r) =>
            r.service === record.service &&
            r.baselineImageId === record.baselineImageId &&
            r.imageId !== record.imageId &&
            r.inspectedAt > latest.at &&
            compareRecords(base, r).findings.every((f) => f.severity !== "blocking"),
        )
        .sort((a, b) => a.inspectedAt.localeCompare(b.inspectedAt))[0];
      remediation = corrected
        ? {
            status: "pending-rollout",
            detail: `a corrected artifact (${shortId(corrected.imageId)}) is inspected and clear, but ${environment} still points at ${shortId(latest.imageId)}. A clean build does not prove a rollout.`,
            correctedImageId: corrected.imageId,
          }
        : {
            status: "unresolved",
            detail: `no inspected, blocking-free replacement exists yet for ${environment}; the finding stays open`,
          };
    } else if (history.slice(0, -1).some((d) => {
      const prior = records.get(d.imageId);
      const priorBase = prior?.baselineImageId ? records.get(prior.baselineImageId) : undefined;
      return prior && priorBase && compareRecords(priorBase, prior).findings.some((f) => f.severity === "blocking");
    })) {
      remediation = {
        status: "verified",
        detail: `the environment now points at ${shortId(latest.imageId)}, inspected clear against baseline ${shortId(base.imageId)}; the earlier blocking release is no longer deployed`,
      };
    } else {
      remediation = { status: "not-needed", detail: "no blocking finding in this deployment" };
    }
    out.push({
      environment,
      imageId: latest.imageId,
      deployedAt: latest.at,
      note: latest.note,
      inspected: true,
      verdict: cmp.verdict,
      archiveLabel: diffLabel(cmp),
      blocking,
      advisoryCount: cmp.findings.filter((f) => f.severity === "advisory").length,
      baselineImageId: record.baselineImageId,
      remediation,
      reference: `env:${environment}/${shortId(latest.imageId)}`,
    });
  }
  return out;
}
