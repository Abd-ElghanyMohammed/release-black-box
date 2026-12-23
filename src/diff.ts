import type { ReleaseRecord } from "./model.js";
import { shortId } from "./model.js";
import { compareRecords, diffLabel } from "./analyze.js";
import type { CheckBundle } from "./checks/model.js";
import { statusOf } from "./checks/model.js";
import type { VulnMatch } from "./checks/grype.js";
import { sortBySeverity } from "./checks/grype.js";
import type { SecretFinding } from "./checks/gitleaks.js";
import { diffVulnerabilities } from "./checks/store.js";

export interface DiffRow {
  field: string;
  baseline: string;
  candidate: string;
  changed: boolean;
  note?: string;
}

export interface PairDiff {
  baseline: { label: string; imageId: string; revision: string | null };
  candidate: { label: string; imageId: string; revision: string | null };
  rows: DiffRow[];
  changedCount: number;
  sameImage: boolean;
  archiveLabel: string;
}

export interface PairDiffInput {
  base: ReleaseRecord;
  cand: ReleaseRecord;
  baseChecks?: CheckBundle;
  candChecks?: CheckBundle;
  baseVulns?: VulnMatch[];
  candVulns?: VulnMatch[];
  baseSecrets?: SecretFinding[];
  candSecrets?: SecretFinding[];
  labels?: { base?: string; cand?: string };
}

const fmtList = (items: string[], limit = 4): string => {
  if (items.length === 0) return "none";
  return items.length <= limit ? items.join(", ") : `${items.slice(0, limit).join(", ")} +${items.length - limit} more`;
};

/** Field-by-field comparison of two stored releases, including what the checks observed. */
export function pairDiff(input: PairDiffInput): PairDiff {
  const { base, cand } = input;
  const cmp = compareRecords(base, cand);
  const diff = diffVulnerabilities(input.baseVulns ?? null, input.candVulns ?? []);
  const baseChecks = input.baseChecks;
  const candChecks = input.candChecks;
  const rows: DiffRow[] = [];

  const push = (field: string, b: string, c: string, note?: string, changedOverride?: boolean) => {
    rows.push({ field, baseline: b, candidate: c, changed: changedOverride ?? b !== c, note });
  };
  const REF = "— (reference)";

  push("Image ID", shortId(base.imageId), shortId(cand.imageId), cmp.sameImage ? "identical artifact" : "different config digest");
  push("Archive format", `${base.format}, ${base.layerCount} layers`, `${cand.format}, ${cand.layerCount} layers`);
  push("Source revision", base.config.sourceRevision ?? "none", cand.config.sourceRevision ?? "none");
  push(
    "Default runtime user",
    `${base.config.defaultUser === "" ? "<implicit root>" : base.config.defaultUser}${base.config.userIsRoot ? " (root)" : ""}`,
    `${cand.config.defaultUser === "" ? "<implicit root>" : cand.config.defaultUser}${cand.config.userIsRoot ? " (root)" : ""}`,
  );
  push("Entrypoint", base.config.entrypoint.join(" ") || "none", cand.config.entrypoint.join(" ") || "none");
  push("Command", base.config.cmd.join(" ") || "none", cand.config.cmd.join(" ") || "none");
  push("Working directory", base.config.workingDir || "none", cand.config.workingDir || "none");
  const envNames = (r: ReleaseRecord) => Object.keys(r.config.env).sort();
  push("Environment variable names", fmtList(envNames(base)), fmtList(envNames(cand)), "values are never printed");

  const pkgChange = (kind: string, items: { name: string; from?: string; to?: string }[]) =>
    items.length ? `${items.length} ${kind}: ${fmtList(items.map((p) => `${p.name}${p.to ? `@${p.to}` : p.from ? `@${p.from}` : ""}`))}` : "none";
  push("Packages (built-in reader)", `${base.inventory.packages.length}`, `${cand.inventory.packages.length}`);
  push("Packages added", REF, pkgChange("added", cmp.packages.added), "candidate against baseline", cmp.packages.added.length > 0);
  push("Package versions changed", REF, pkgChange("changed", cmp.packages.versionChanged), "candidate against baseline", cmp.packages.versionChanged.length > 0);
  push("Packages removed", REF, pkgChange("removed", cmp.packages.removed), "candidate against baseline", cmp.packages.removed.length > 0);
  const sbomText = (b?: CheckBundle) => {
    if (!b) return "not run";
    const check = b.checks.find((c) => c.id === "syft-sbom");
    if (!check) return "not run";
    if (check.status === "blocked" || check.status === "absent" || check.status === "error") return `${check.status} (unknown, not zero)`;
    return `${String(check.facts.components ?? "?")} packages (check ${check.status})`;
  };
  const sbomCount = (b?: CheckBundle) => {
    const check = b?.checks.find((c) => c.id === "syft-sbom");
    return check && (check.status === "pass" || check.status === "fail") ? Number(check.facts.components ?? 0) : null;
  };
  const baseSbom = sbomCount(baseChecks);
  const candSbom = sbomCount(candChecks);
  push("SBOM packages (Syft)", sbomText(baseChecks), sbomText(candChecks), "a blocked check is unknown, not zero", baseSbom !== null && candSbom !== null ? baseSbom !== candSbom : true);
  push(
    "Files",
    REF,
    `added ${cmp.files.addedCount}, modified ${cmp.files.modifiedCount}, removed ${cmp.files.removedCount}`,
    "candidate against baseline",
    cmp.files.addedCount + cmp.files.modifiedCount + cmp.files.removedCount > 0,
  );
  const baseVulnCount = input.baseVulns ? input.baseVulns.length : null;
  const candVulnCount = input.candVulns ? input.candVulns.length : null;
  push(
    "Advisory matches",
    baseVulnCount === null ? "not scanned" : String(baseVulnCount),
    candVulnCount === null ? "not scanned" : `${candVulnCount}${diff.baselineAvailable ? ` (${diff.introduced.length} new, ${diff.resolved.length} fixed)` : ""}`,
    "triage items, not proof of exploitability",
    baseVulnCount !== null && candVulnCount !== null ? baseVulnCount !== candVulnCount : true,
  );
  const baseSecretCount = input.baseSecrets ? input.baseSecrets.length : null;
  const candSecretCount = input.candSecrets ? input.candSecrets.length : null;
  push(
    "Credential matches",
    baseSecretCount === null ? "not scanned" : String(baseSecretCount),
    candSecretCount === null ? "not scanned" : String(candSecretCount),
    "values are never stored",
    baseSecretCount !== null && candSecretCount !== null ? baseSecretCount !== candSecretCount : true,
  );
  const policyText = (b?: CheckBundle) => {
    if (!b) return "not run";
    const check = b.checks.find((c) => c.id === "conftest-policy");
    if (!check) return "not run";
    if (check.status === "blocked" || check.status === "absent") return check.status;
    const denies = check.evidence.filter((e) => e.kind === "deny").length;
    const warns = check.evidence.filter((e) => e.kind === "warn").length;
    return `${denies} denied, ${warns} warning(s)`;
  };
  push("Release rules", policyText(baseChecks), policyText(candChecks));

  const reText = (b: CheckBundle | undefined, id: string) => {
    const check = b?.checks.find((c) => c.id === id);
    if (!check) return "not run";
    if (check.status === "blocked" || check.status === "absent" || check.status === "error" || check.status === "skipped") return check.status;
    const facts = check.facts as { findings?: number; rules?: string[] };
    return `${facts.findings ?? 0} finding(s)${facts.rules?.length ? `: ${fmtList(facts.rules)}` : ""}`;
  };
  const reCount = (b: CheckBundle | undefined, id: string) => Number((b?.checks.find((c) => c.id === id)?.facts as { findings?: number } | undefined)?.findings ?? 0);
  push("Binary findings (blint)", reText(baseChecks, "blint-binaries"), reText(candChecks, "blint-binaries"), "static header and hardening analysis", reCount(baseChecks, "blint-binaries") !== reCount(candChecks, "blint-binaries"));
  push("YARA matches", reText(baseChecks, "yara-rules"), reText(candChecks, "yara-rules"), "organisation rules", reCount(baseChecks, "yara-rules") !== reCount(candChecks, "yara-rules"));
  push("Capability findings (malcontent)", reText(baseChecks, "malcontent-capabilities"), reText(candChecks, "malcontent-capabilities"), "static capability indicators", reCount(baseChecks, "malcontent-capabilities") !== reCount(candChecks, "malcontent-capabilities"));

  // capa deltas are reported by ATT&CK/MBC id, not only by count: a new technique id on the
  // candidate is the thing a reviewer needs to see.
  const capaText = (b: CheckBundle | undefined) => {
    const check = b?.checks.find((c) => c.id === "capa-capabilities");
    if (!check) return "not run";
    if (["blocked", "absent", "error", "skipped"].includes(check.status)) return check.status;
    const facts = check.facts as { findings?: number; attack?: string[]; mbc?: string[]; coverage?: { analysed: number; attempted: number } };
    const cov = facts.coverage ? ` (${facts.coverage.analysed}/${facts.coverage.attempted} analysed)` : "";
    const attack = facts.attack?.length ? `: ATT&CK ${fmtList(facts.attack)}` : "";
    const mbc = facts.mbc?.length ? `, MBC ${facts.mbc.length} id(s)` : "";
    return `${facts.findings ?? 0} capability finding(s)${cov}${attack}${mbc}`;
  };
  const capaIds = (b: CheckBundle | undefined) => {
    const facts = b?.checks.find((c) => c.id === "capa-capabilities")?.facts as { attack?: string[] } | undefined;
    return new Set(facts?.attack ?? []);
  };
  const baseAttack = capaIds(baseChecks);
  const candAttack = capaIds(candChecks);
  const attackDelta = [...candAttack].filter((a) => !baseAttack.has(a));
  push(
    "Capability findings (capa)",
    capaText(baseChecks),
    capaText(candChecks),
    attackDelta.length ? `new ATT&CK id(s) against the baseline: ${fmtList(attackDelta)}` : "behaviour the code can perform, not proof it does",
    [...baseAttack].sort().join(",") !== [...candAttack].sort().join(",") || reCount(baseChecks, "capa-capabilities") !== reCount(candChecks, "capa-capabilities"),
  );

  const unblobText = (b: CheckBundle | undefined) => {
    const check = b?.checks.find((c) => c.id === "unblob-unpack");
    if (!check) return "not run";
    if (["blocked", "absent", "error", "skipped"].includes(check.status)) return check.status;
    const f = check.facts as { archives?: number; extractedFiles?: number; unknownChunks?: number; highEntropyChunks?: number; maxEntropyBits?: number | null };
    return `${f.archives ?? 0} container(s), ${f.extractedFiles ?? 0} file(s) extracted, ${f.unknownChunks ?? 0} unidentified${f.highEntropyChunks ? ` (${f.highEntropyChunks} at >= 7.2 bits/byte, highest ${Number(f.maxEntropyBits).toFixed(2)})` : ""}`;
  };
  const unblobFacts = (b: CheckBundle | undefined) => {
    const f = b?.checks.find((c) => c.id === "unblob-unpack")?.facts as { archives?: number; highEntropyChunks?: number } | undefined;
    return `${f?.archives ?? 0}:${f?.highEntropyChunks ?? 0}`;
  };
  push("Nested content (unblob)", unblobText(baseChecks), unblobText(candChecks), "archives unpacked so the other checks can see inside them", unblobFacts(baseChecks) !== unblobFacts(candChecks));

  const changedCount = rows.filter((r) => r.changed).length;
  return {
    baseline: { label: input.labels?.base ?? `Release ${shortId(base.imageId)}`, imageId: base.imageId, revision: base.config.sourceRevision },
    candidate: { label: input.labels?.cand ?? `Release ${shortId(cand.imageId)}`, imageId: cand.imageId, revision: cand.config.sourceRevision },
    rows,
    changedCount,
    sameImage: cmp.sameImage,
    archiveLabel: diffLabel(cmp),
  };
}

function esc(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function diffTable(diff: PairDiff): string {
  const rows = diff.rows
    .map(
      (r) => `<tr class="${r.changed ? "changed" : ""}">
      <td>${esc(r.field)}${r.note ? `<div class="muted">${esc(r.note)}</div>` : ""}</td>
      <td>${esc(r.baseline)}</td>
      <td>${esc(r.candidate)}</td>
      <td>${r.changed ? "changed" : "same"}</td>
    </tr>`,
    )
    .join("");
  return `<table class="grid diff"><thead><tr><th>Field</th><th>${esc(diff.baseline.label)} <span class="muted">${esc(shortId(diff.baseline.imageId))}</span></th><th>${esc(diff.candidate.label)} <span class="muted">${esc(shortId(diff.candidate.imageId))}</span></th><th></th></tr></thead><tbody>${rows}</tbody></table>`;
}

export function renderDiffPage(input: { service: string; generatedAt: string; diff: PairDiff; limits: string[]; top: VulnMatch[] }): string {
  const topRows = input.top
    .slice(0, 10)
    .map((m) => `<tr><td><code>${esc(m.id)}</code></td><td>${esc(m.package)}@${esc(m.version)}</td><td>${esc(m.severity)}</td><td>${esc(m.fixedIn[0] ?? "no fix published")}</td></tr>`)
    .join("");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Release comparison - ${esc(input.service)}</title>
<style>
body{margin:0;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:#0f172a;background:#f5f7fb}
header{background:linear-gradient(135deg,#0b1f44,#123a7a);color:#fff;padding:24px 30px}header h1{margin:0 0 6px;font-size:21px}header p{margin:0;opacity:.85;font-size:13px}
.wrap{max-width:1080px;margin:0 auto;padding:20px 18px 48px}
.card{background:#fff;border:1px solid #dfe4ec;border-radius:10px;padding:16px 18px;margin:16px 0}
h2{font-size:16px;margin:22px 0 8px}
table.grid{width:100%;border-collapse:collapse;font-size:13px}
table.grid th{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:#5b6779;border-bottom:1px solid #dfe4ec;padding:8px 9px}
table.grid td{border-bottom:1px solid #dfe4ec;padding:8px 9px;vertical-align:top}
table.diff tr.changed td{background:#fffdf5}
code{font:11.5px ui-monospace,Menlo,monospace;background:#eef2f9;padding:1px 5px;border-radius:4px}
.muted{color:#5b6779;font-size:11.5px}
.notice{border-left:4px solid #1d4ed8;background:#eaf0fe;padding:11px 14px;border-radius:6px;font-size:13px;margin:16px 0}
@media(max-width:760px){header{padding:18px 16px}.wrap{padding:14px 12px 36px}
table.grid{display:block;width:100%}table.grid thead{display:none}table.grid tbody,table.grid tr{display:block}
table.grid tr{border:1px solid #dfe4ec;border-radius:8px;padding:8px 10px;margin:8px 0}
table.grid td{display:block;border:0;padding:3px 0;white-space:normal;word-break:break-word}
table.grid td:first-child{font-weight:600}}
</style></head>
<body>
<header><h1>${esc(input.diff.baseline.label)} &rarr; ${esc(input.diff.candidate.label)}</h1><p>${esc(input.service)} &middot; field-by-field release comparison &middot; generated ${esc(input.generatedAt)}</p></header>
<div class="wrap">
  <div class="notice"><strong>${input.diff.changedCount} field(s) differ.</strong> Archive diff verdict: ${esc(input.diff.archiveLabel)}. Differences are facts about the two artifacts; they are not a judgement that either one is safe. A check shown as blocked or not run means the fact is unknown, never that it passed.</div>
  <section class="card">${diffTable(input.diff)}</section>
  ${topRows ? `<h2>Highest-severity advisory matches in the candidate</h2><section class="card"><table class="grid"><thead><tr><th>Advisory</th><th>Package</th><th>Severity</th><th>Fixed in</th></tr></thead><tbody>${topRows}</tbody></table><p class="muted">Matches are triage items; none of them proves the code path is reachable or exploitable.</p></section>` : ""}
  <h2>Limits</h2><section class="card"><ul class="muted">${input.limits.map((l) => `<li>${esc(l)}</li>`).join("")}</ul></section>
</div>
</body></html>`;
}

export { sortBySeverity };
