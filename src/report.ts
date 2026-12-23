import type { ReleaseRecord } from "./model.js";
import { shortId } from "./model.js";
import { diffLabel, type Comparison, type Deployment, type EnvStatus, type Finding } from "./analyze.js";

export interface ReportEntry {
  label: string;
  role: "approved baseline" | "candidate" | "corrected candidate" | "reference";
  record: ReleaseRecord;
  cmp?: Comparison;
}

export interface ReportInput {
  service: string;
  fixtureId: string;
  generatedAt: string;
  entries: ReportEntry[];
  environments: EnvStatus[];
  deployments: Deployment[];
  limits: string[];
  inventoryMethod: string;
}

function esc(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const SEV_LABEL: Record<Finding["severity"], string> = { blocking: "Blocking", advisory: "Review", info: "Info" };
const VERDICT_LABEL: Record<string, string> = {
  clean: "No archive differences",
  attention: "Archive differences to review",
  blocking: "Blocking archive difference",
  uninspected: "Not inspected",
};
const REM_LABEL: Record<string, string> = {
  verified: "Verified",
  "pending-rollout": "Pending rollout",
  unresolved: "Unresolved",
  unknown: "Unknown",
  "not-needed": "Not needed",
};

function chip(kind: string, text: string): string {
  return `<span class="chip ${esc(kind)}">${esc(text)}</span>`;
}

function findingsTable(findings: Finding[]): string {
  if (findings.length === 0) return `<p class="muted">No differences found against the approved baseline.</p>`;
  const rows = findings
    .map(
      (f) => `<tr>
      <td>${chip(f.severity, SEV_LABEL[f.severity])}</td>
      <td><strong>${esc(f.rule)}</strong><div class="muted">${esc(f.title)}</div></td>
      <td>${esc(f.detail)}</td>
      <td><ul class="evidence">${f.evidence.map((e) => `<li><span class="kind">${esc(e.kind)}</span> ${esc(e.detail)}</li>`).join("")}</ul></td>
    </tr>`,
    )
    .join("");
  return `<table class="grid"><thead><tr><th>Severity</th><th>Rule</th><th>What changed</th><th>Evidence</th></tr></thead><tbody>${rows}</tbody></table>`;
}

function packageTable(cmp: Comparison): string {
  const rows: string[] = [];
  for (const p of cmp.packages.added) {
    rows.push(`<tr><td>${chip("advisory", "added")}</td><td>${esc(p.ecosystem)}</td><td>${esc(p.name)}</td><td>${esc(p.to)}</td><td>${p.evidence.map((e) => esc(e.detail)).join("<br>")}</td></tr>`);
  }
  for (const p of cmp.packages.versionChanged) {
    rows.push(`<tr><td>${chip("advisory", "changed")}</td><td>${esc(p.ecosystem)}</td><td>${esc(p.name)}</td><td>${esc(p.from)} &rarr; ${esc(p.to)}</td><td>${p.evidence.map((e) => esc(e.detail)).join("<br>")}</td></tr>`);
  }
  for (const p of cmp.packages.removed) {
    rows.push(`<tr><td>${chip("info", "removed")}</td><td>${esc(p.ecosystem)}</td><td>${esc(p.name)}</td><td>${esc(p.from)}</td><td>${p.evidence.map((e) => esc(e.detail)).join("<br>")}</td></tr>`);
  }
  if (!rows.length) return `<p class="muted">Package inventory is identical to the approved baseline.</p>`;
  return `<table class="grid"><thead><tr><th>Change</th><th>Ecosystem</th><th>Package</th><th>Version</th><th>Evidence</th></tr></thead><tbody>${rows.join("")}</tbody></table>`;
}

function fileSummary(cmp: Comparison): string {
  const list = (items: { path: string; layer: number }[], cls: string) =>
    items
      .slice(0, 8)
      .map((f) => `<li class="${cls}">${esc(f.path)} <span class="kind">layer ${f.layer}</span></li>`)
      .join("");
  const more = (n: number) => (n > 8 ? `<li class="muted">+${n - 8} more</li>` : "");
  return `<div class="cols3">
    <div><h4>Added (${cmp.files.addedCount})</h4><ul class="files">${list(cmp.files.added, "add")}${more(cmp.files.addedCount)}</ul></div>
    <div><h4>Modified (${cmp.files.modifiedCount})</h4><ul class="files">${list(cmp.files.modified, "mod")}${more(cmp.files.modifiedCount)}</ul></div>
    <div><h4>Removed (${cmp.files.removedCount})</h4><ul class="files">${list(cmp.files.removed, "del")}${more(cmp.files.removedCount)}</ul></div>
  </div>`;
}

function entrySection(entry: ReportEntry): string {
  const r = entry.record;
  const verdict = entry.cmp?.verdict ?? "clean";
  const archiveLabel = entry.cmp ? diffLabel(entry.cmp) : "Approved reference";
  const userText = r.config.defaultUser === "" ? "<implicit root>" : r.config.defaultUser;
  const identityChip = r.config.userIsRoot ? chip("blocking", `default user: ${userText} (root)`) : chip("clean", `default user: ${userText} (non-root)`);
  return `<section class="card">
    <div class="cardhead">
      <div><h3>${esc(entry.label)} <span class="role">${esc(entry.role)}</span></h3>
      <div class="ids">image <code>${esc(r.imageId)}</code> &middot; ${esc(r.layerCount)} layers &middot; revision ${esc(r.config.sourceRevision ?? "none")}</div></div>
      <div class="right">${chip(verdict, archiveLabel)}<div class="muted" style="font-size:11px;margin-top:4px;text-align:right">archive diff only</div></div>
    </div>
    <div class="facts">
      <div><span>Default runtime user (image config)</span><strong>${identityChip}</strong></div>
      <div><span>Working dir</span><strong>${esc(r.config.workingDir || "-")}</strong></div>
      <div><span>Entrypoint</span><strong>${esc(r.config.entrypoint.join(" ") || "-")}</strong></div>
      <div><span>Packages inventoried</span><strong>${r.inventory.packages.length}</strong></div>
    </div>
    ${entry.cmp ? `<h4>Findings against approved baseline</h4>${findingsTable(entry.cmp.findings)}<h4>Package differences</h4>${packageTable(entry.cmp)}<h4>File-level evidence</h4>${fileSummary(entry.cmp)}` : `<p class="muted">Approved reference. Differences are reported against this image.</p>`}
  </section>`;
}

export function renderReport(input: ReportInput): string {
  const envRows = input.environments
    .map(
      (e) => `<tr>
      <td><strong>${esc(e.environment)}</strong></td>
      <td><code>${esc(e.imageId ? shortId(e.imageId) : "none")}</code>${e.note ? `<div class="muted">${esc(e.note)}</div>` : ""}</td>
      <td>${chip(e.verdict, VERDICT_LABEL[e.verdict] ?? e.verdict)}</td>
      <td>${chip(e.remediation.status, REM_LABEL[e.remediation.status] ?? e.remediation.status)}<div class="muted">${esc(e.remediation.detail)}</div></td>
    </tr>`,
    )
    .join("");
  const blockingCount = input.entries.reduce((n, e) => n + (e.cmp?.findings.filter((f) => f.severity === "blocking").length ?? 0), 0);
  const deployRows = input.deployments
    .map((d) => `<tr><td>${esc(d.environment)}</td><td><code>${esc(shortId(d.imageId))}</code></td><td>${esc(d.at)}</td><td>${esc(d.note ?? "")}</td></tr>`)
    .join("");

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Release Black Box - ${esc(input.service)}</title>
<style>
:root{--ink:#0f172a;--muted:#5b6779;--line:#dfe4ec;--bg:#f5f7fb;--card:#fff;--blue:#1d4ed8;--red:#b42318;--amber:#b54708;--green:#067647}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:var(--ink);background:var(--bg)}
header{background:linear-gradient(135deg,#0b1f44,#123a7a);color:#fff;padding:28px 32px}
header h1{margin:0 0 6px;font-size:24px;letter-spacing:.2px}header p{margin:0;opacity:.85;font-size:14px}
.wrap{max-width:1120px;margin:0 auto;padding:24px 20px 56px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:20px 22px;margin:18px 0;box-shadow:0 1px 2px rgba(15,23,42,.04)}
.cardhead{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;border-bottom:1px solid var(--line);padding-bottom:12px;margin-bottom:14px}
h2{font-size:18px;margin:26px 0 8px}h3{font-size:16px;margin:0 0 4px}h4{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:18px 0 8px}
.role{font-weight:400;font-size:12px;color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:2px 8px;margin-left:6px;vertical-align:middle}
.ids{font-size:12px;color:var(--muted);word-break:break-all}code{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;background:#eef2f9;padding:1px 5px;border-radius:4px}
.chip{display:inline-block;font-size:12px;font-weight:600;padding:3px 9px;border-radius:999px;border:1px solid transparent;white-space:nowrap}
.chip.blocking{background:#fdecea;color:var(--red);border-color:#f6c9c4}
.chip.advisory{background:#fff4e5;color:var(--amber);border-color:#f7d9a8}
.chip.info{background:#eef2f9;color:#334155;border-color:#d8e0ee}
.chip.clean,.chip.verified,.chip.not-needed{background:#e7f6ee;color:var(--green);border-color:#b7e3c8}
.chip.attention,.chip.pending-rollout,.chip.unresolved{background:#fff4e5;color:var(--amber);border-color:#f7d9a8}
.chip.unknown,.chip.uninspected{background:#fdecea;color:var(--red);border-color:#f6c9c4}
.facts{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
.facts>div{border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.facts span{display:block;font-size:12px;color:var(--muted);margin-bottom:4px}.facts strong{font-size:13px;font-weight:600}
table.grid{width:100%;border-collapse:collapse;font-size:13px}
table.grid th{text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);border-bottom:1px solid var(--line);padding:8px 10px}
table.grid td{border-bottom:1px solid var(--line);padding:10px;vertical-align:top}
ul.evidence{margin:0;padding-left:16px}ul.evidence li{margin:2px 0;font-size:12px;color:#334155}
.kind{font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:var(--blue);background:#eaf0fe;border-radius:4px;padding:1px 5px;margin-right:4px}
.cols3{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
ul.files{margin:0;padding-left:16px;font-size:12px}ul.files li{margin:3px 0;word-break:break-all}
ul.files li.add::marker{color:var(--red)}ul.files li.mod::marker{color:var(--amber)}ul.files li.del::marker{color:var(--green)}
.muted{color:var(--muted);font-size:12px}
.notice{border-left:4px solid var(--blue);background:#eaf0fe;padding:12px 14px;border-radius:6px;font-size:13px;margin:18px 0}
.limits{font-size:13px}.limits li{margin:4px 0}
footer{margin-top:28px;font-size:12px;color:var(--muted)}
@media(max-width:820px){.facts,.cols3{grid-template-columns:1fr 1fr}}
@media(max-width:760px){.facts,.cols3{grid-template-columns:1fr}header{padding:20px 18px}.wrap{padding:16px 12px 40px}
table.grid{display:block;width:100%}table.grid thead{display:none}
table.grid tbody,table.grid tr{display:block}
table.grid tr{border:1px solid var(--line);border-radius:8px;padding:8px 10px;margin:8px 0}
table.grid td{display:block;border:0;padding:3px 0;white-space:normal;word-break:break-word}
table.grid td:first-child{font-weight:600}}
</style></head>
<body>
<header>
  <h1>Release Black Box &mdash; ${esc(input.service)}</h1>
  <p>Synthetic fixture ${esc(input.fixtureId)} &middot; offline inspection &middot; generated ${esc(input.generatedAt)}</p>
</header>
<div class="wrap">
  <div class="notice"><strong>What this page covers.</strong> Archive-level differences between locally built versions of one test service, and the deployment record that maps an exact image ID to an environment. It does not include the SBOM, advisory matching, credential scan, provenance or release rules: those live on <code>dashboard.html</code> and can fail while the archive diff is clean. A clean diff is not a safety verdict. ${blockingCount} blocking archive difference(s) in this run.</div>

  <h2>Deployments</h2>
  <section class="card"><table class="grid"><thead><tr><th>Environment</th><th>Deployed image</th><th>Archive diff verdict</th><th>Remediation</th></tr></thead><tbody>${envRows || `<tr><td colspan="4" class="muted">No deployments recorded.</td></tr>`}</tbody></table></section>

  <h2>Releases</h2>
  ${input.entries.map(entrySection).join("\n")}

  <h2>Deployment ledger (local mock)</h2>
  <section class="card"><table class="grid"><thead><tr><th>Environment</th><th>Image</th><th>Recorded at</th><th>Note</th></tr></thead><tbody>${deployRows || `<tr><td colspan="4" class="muted">Empty ledger.</td></tr>`}</tbody></table>
  <p class="muted">The ledger is a local JSON file written for this demo. It is not connected to any CI system, cluster or registry, and no deployment was performed.</p></section>

  <h2>Limits of this evidence</h2>
  <section class="card"><ul class="limits">${input.limits.map((l) => `<li>${esc(l)}</li>`).join("")}</ul>
  <p class="muted">Inventory method: ${esc(input.inventoryMethod)}</p>
  <p class="muted">Scope: this page compares archive contents and config. Scanner results, release rules and the gate decision for the same releases are on dashboard.html.</p></section>

  <footer>Release Black Box v0.3 &middot; offline artifact inspection &middot; no image was executed, no network access, no production data.</footer>
</div>
</body></html>
`;
}
