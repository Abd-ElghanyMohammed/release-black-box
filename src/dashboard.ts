import type { CheckResult } from "./checks/model.js";
import type { VulnMatch } from "./checks/grype.js";
import type { SecretFinding } from "./checks/gitleaks.js";
import type { Deployment, EnvStatus, Finding } from "./analyze.js";
import { shortId, type ReleaseRecord } from "./model.js";
import { STATUS_LABEL, type CheckBundle } from "./checks/model.js";
import { compareRecords, diffLabel } from "./analyze.js";
import { diffTable, type PairDiff } from "./diff.js";
import { diffVulnerabilities, extraFindings, mergeFindings, type VulnData } from "./checks/store.js";
import { sortBySeverity } from "./checks/grype.js";

export interface DashboardRelease {
  label: string;
  role: string;
  imageId: string;
  revision: string | null;
  format: string;
  layers: number;
  user: { raw: string; isRoot: boolean; kind: string };
  packages: number;
  sbomComponents: number | null;
  checks: CheckResult[];
  verdict: string;
  archiveLabel: string;
  /** File name of the archive this record was built from, when the record kept it. */
  archiveName: string | null;
  findings: Finding[];
  vulns: {
    total: number;
    bySeverity: Record<string, number>;
    fixable: number;
    introduced: number;
    resolved: number;
    dbBuilt: string | null;
    dbAgeDays: number | null;
    top: VulnMatch[];
  };
  secrets: SecretFinding[];
  provenance: { status: string; subjectMatches: boolean; signatureValid: boolean; builderId: string | null; keyFingerprint: string | null };
  policy: { denies: string[]; warns: string[] };
  gate: { decision: string; reasons: string[] };
}

export interface DashboardInput {
  service: string;
  generatedAt: string;
  releases: DashboardRelease[];
  environments: EnvStatus[];
  deployments: Deployment[];
  tools: Record<string, { version: string | null; path: string | null }>;
  limits: string[];
  provenanceControls?: { name: string; expected: string; observed: string; status: string }[];
  pairDiff?: PairDiff;
  pairTitle?: string;
  /**
   * Package-integrity checks run against a project directory rather than an image. They are
   * rendered as their own section because they describe the source, not the artifact.
   */
  npmChecks?: { project: string; label: string; check: CheckResult }[];
}

function esc(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const GATE_LABEL: Record<string, string> = { allow: "Allow (current rules)", review: "Review", block: "Block" };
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

const STATUS_CHIP: Record<string, string> = { pass: "clean", fail: "blocking", blocked: "unknown", error: "blocking", absent: "info" };

function checkCell(check: CheckResult | undefined): string {
  if (!check) return `<span class="muted">not run</span>`;
  return `${chip(STATUS_CHIP[check.status] ?? "info", STATUS_LABEL[check.status])}<div class="tiny">${esc(check.tool.name)} ${esc(check.tool.version ?? "")}</div>`;
}

/** Ordering for triage only: the worst severity present, never a claim of exploitability. */
export function triagePriority(counts: Record<string, number>, fixable: number): { label: string; tone: string } {
  for (const [sev, tone] of [["Critical", "blocking"], ["High", "blocking"], ["Medium", "advisory"], ["Low", "info"], ["Negligible", "info"], ["Unknown", "info"]] as [string, string][]) {
    if ((counts[sev] ?? 0) > 0) return { label: `${sev}${fixable ? `, ${fixable} fixable` : ""}`, tone };
  }
  return { label: "none matched", tone: "clean" };
}

function sevRow(counts: Record<string, number>): string {
  return ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]
    .filter((s) => (counts[s] ?? 0) > 0)
    .map((s) => `<span class="sev sev-${s.toLowerCase()}">${s} ${counts[s]}</span>`)
    .join(" ");
}

/** The body of a package-integrity block, shared by the per-release and project sections. */
function npmTable(check: CheckResult): string {
  const items = (check.facts.items as { rule: string; file: string; severity: string; offset: number | null; address: string | null; tool: string; detail?: string }[] | undefined) ?? [];
  const mode = String(check.facts.registryMode ?? "");
  return `<p class="tiny muted" style="margin:0 0 8px">${esc(check.summary)}${check.coverage ? ` Coverage ${check.coverage.analysed}/${check.coverage.attempted} verified, ${check.coverage.failed.length} blocked, ${check.coverage.skipped.length} not installed.` : ""}${mode ? ` Registry mode: ${esc(mode)}.` : ""}</p>
    ${items.length
      ? `<table class="grid compact"><thead><tr><th>Rule</th><th>Package</th><th>Severity</th><th>What it means</th></tr></thead><tbody>${items
          .slice(0, 10)
          .map((it) => `<tr><td><code>${esc(it.rule)}</code></td><td><code>${esc(it.file)}</code></td><td>${chip(it.severity === "critical" || it.severity === "high" ? "blocking" : "advisory", it.severity)}</td><td class="tiny">${esc(String(it.detail ?? "").slice(0, 240))}</td></tr>`)
          .join("")}</tbody></table>`
      : `<p class="tiny muted">No package-integrity finding: every package in the lockfile was verified against its pinned integrity and source.</p>`}
    <p class="tiny muted">A package that could not be verified is counted as blocked, not as a pass. With registry mode off nothing was fetched; with it on, the registry comparison is the only network step in this tool.</p>`;
}

function releaseCard(r: DashboardRelease): string {
  const gateChip = chip(r.gate.decision === "allow" ? "clean" : r.gate.decision === "review" ? "advisory" : "blocking", GATE_LABEL[r.gate.decision] ?? r.gate.decision);
  const vulnRows = r.vulns.top
    .slice(0, 8)
    .map(
      (m) => `<tr><td><code>${esc(m.id)}</code></td><td>${esc(m.package)}@${esc(m.version)}</td><td>${chip(m.severity === "Critical" || m.severity === "High" ? "blocking" : "advisory", m.severity)}</td><td>${esc(m.fixedIn[0] ?? "no fix published")}</td></tr>`,
    )
    .join("");
  const secretRows = r.secrets
    .slice(0, 8)
    .map((s) => `<tr><td><code>${esc(s.ruleId)}</code></td><td>${esc(s.file)}</td><td>${s.startLine}</td><td class="muted">value discarded</td></tr>`)
    .join("");
  const findingRows = r.findings
    .map((f) => `<tr><td>${chip(f.severity === "blocking" ? "blocking" : f.severity === "advisory" ? "advisory" : "info", f.severity)}</td><td><strong>${esc(f.rule)}</strong><div class="muted">${esc(f.title)}</div></td><td>${esc(f.detail)}</td></tr>`)
    .join("");

  const reIds = ["unblob-unpack", "blint-binaries", "yara-rules", "malcontent-capabilities", "capa-capabilities"];
  const reChecks = r.checks.filter((c) => reIds.includes(c.id));
  const reRows = reChecks
    .flatMap((c) => {
      const items = (c.facts.items as { rule: string; file: string; severity: string; offset: number | null; address: string | null; attack?: string[]; mbc?: string[] }[] | undefined) ?? [];

      const cov = c.coverage ? `${c.coverage.analysed}/${c.coverage.attempted}` : "-";
      const head = `<tr><td><strong>${esc(c.name)}</strong><div class="tiny muted">${esc(c.tool.name)} ${esc(c.tool.version ?? "?")} &middot; coverage ${esc(cov)} &middot; ${esc(c.status)}</div></td>`;
      if (!items.length) {
        return [`${head}<td colspan="3" class="tiny muted">${esc(c.status === "blocked" ? "blocked: no result" : c.status === "skipped" ? "nothing to analyse" : "no finding")}</td></tr>`];
      }
      return items.slice(0, 6).map((it, i) => {
        // Framework ids belong to the rule that produced them, never to the first row of a list.
        const ids = [...(it.attack ?? []), ...(it.mbc ?? [])];
        return (
          (i === 0 ? head : "<tr><td></td>") +
          `<td>${esc(it.rule)}</td><td><code>${esc(it.file)}</code>${it.offset !== null ? ` <span class="tiny muted">@${it.offset}</span>` : ""}${it.address ? ` <span class="tiny muted">${esc(it.address)}</span>` : ""}<div class="tiny muted">reproduce: <code>rbx repro '${esc(`${c.id}:${it.rule}:${it.file}:${it.offset ?? "-"}`)}' --archive ${esc(r.archiveName ?? "<image.tar>")} --from &lt;checks dir&gt;</code></div></td>` +
          `<td>${chip(it.severity === "critical" ? "blocking" : it.severity === "high" ? "blocking" : "info", it.severity)}${ids.length ? `<div class="tiny muted">ATT&amp;CK / MBC: ${esc(ids.join(", "))}</div>` : ""}</td></tr>`
        );
      });
    })
    .join("");
  const reBlock = reChecks.length
    ? `<h4>Reverse-engineering checks: what each one actually found</h4>
    <table class="grid compact"><thead><tr><th>Check</th><th>Finding</th><th>Target</th><th>Severity</th></tr></thead><tbody>${reRows}</tbody></table>
    <p class="tiny muted">A capability or a YARA match is behaviour the code can perform or an indicator that it matched, not proof of intent. A blocked check has no result at all, and is never read as clean.</p>`
    : "";

  // Package integrity is the one check that can leave the machine, so the mode is stated in the
  // heading rather than buried in a note: a reader must be able to tell a network run from an offline one.
  const npmCheck = r.checks.find((c) => c.id === "npm-integrity");
  const npmBlock = npmCheck ? `<h4>Package integrity against the lockfile <span class="muted">&middot; ${esc(String(npmCheck.facts.registryMode ?? ""))}</span></h4>${npmTable(npmCheck)}` : "";

  return `<section class="card">
    <div class="cardhead">
      <div>
        <h3>${esc(r.label)} <span class="role">${esc(r.role)}</span></h3>
        <div class="ids"><code>${esc(r.imageId)}</code> &middot; ${esc(r.format)} &middot; ${r.layers} layers &middot; revision ${esc(r.revision ?? "none")}</div>
      </div>
      <div class="right">${gateChip}${chip(r.archiveLabel === "No archive differences" || r.archiveLabel === "Identical artifact" ? "clean" : r.archiveLabel.startsWith("Blocking") ? "blocking" : "advisory", r.archiveLabel)}<div class="tiny muted" style="margin-top:4px">${chip(r.user.isRoot ? "blocking" : "clean", `user: ${r.user.raw === "" ? "<implicit root>" : r.user.raw}`)}</div></div>
    </div>
    <div class="facts">
      <div><span>Packages (built-in inventory)</span><strong>${r.packages}</strong></div>
      <div><span>SBOM components (Syft)</span><strong>${r.sbomComponents ?? "n/a"}</strong></div>
      <div><span>Advisory matches (triage priority)</span><strong>${r.vulns.total}${r.vulns.introduced ? ` <span class="muted">(+${r.vulns.introduced} new)</span>` : ""} ${chip(triagePriority(r.vulns.bySeverity, r.vulns.fixable).tone, triagePriority(r.vulns.bySeverity, r.vulns.fixable).label)}</strong></div>
      <div><span>Credential matches</span><strong>${r.secrets.length}</strong></div>
    </div>

    <h4>Checks</h4>
    <table class="grid"><thead><tr><th>Check</th><th>Status</th><th>Tool</th><th>Result</th></tr></thead><tbody>
      ${r.checks
        .map((c) => {
          const ev = c.evidence ?? [];
          const detail =
            `<div class="detail">` +
            `<div class="tiny"><strong>Status</strong> ${esc(c.status)}${c.coverage ? ` &middot; coverage attempted ${c.coverage.attempted}, analysed ${c.coverage.analysed}, skipped ${c.coverage.skipped.length}, failed ${c.coverage.failed.length}` : ""}</div>` +
            (ev.length ? `<ul class="rules tiny">${ev.slice(0, 12).map((e) => `<li>${esc(e.kind)}: <code>${esc(String(e.detail).slice(0, 220))}</code></li>`).join("")}</ul>` : `<div class="tiny muted">No evidence rows.</div>`) +
            `<div class="tiny muted">${(c.notes ?? []).map((n) => esc(n)).join(" ")}</div>` +
            `</div>`;
          return `<tr class="checkrow" data-check="${esc(c.id)}"><td>${esc(c.name)}<span class="opener">details</span></td><td>${checkCell(c)}</td><td class="tiny">${esc(c.tool.name)} ${esc(c.tool.version ?? "")} <span class="muted">(${esc(c.tool.origin)})</span></td><td>${esc(c.summary)}</td></tr>` +
            `<tr class="detailrow" hidden><td colspan="4">${detail}</td></tr>`;
        })
        .join("")}
    </tbody></table>

    <h4>Findings against the approved baseline</h4>
    ${findingRows ? `<table class="grid"><thead><tr><th>Severity</th><th>Rule</th><th>Detail</th></tr></thead><tbody>${findingRows}</tbody></table>` : `<p class="muted">No differences against the approved baseline.</p>`}

    <div class="cols2">
      <div>
        <h4>Advisory matches ${r.vulns.dbBuilt ? `<span class="muted">(database built ${esc(r.vulns.dbBuilt)}${r.vulns.dbAgeDays !== null ? `, ${r.vulns.dbAgeDays}d old` : ""})</span>` : ""}</h4>
        <div>${sevRow(r.vulns.bySeverity) || `<span class="muted">none matched</span>`}</div>
        ${vulnRows ? `<table class="grid compact"><thead><tr><th>Advisory</th><th>Package</th><th>Severity</th><th>Fixed in</th></tr></thead><tbody>${vulnRows}</tbody></table>` : ""}
        <p class="tiny muted">A match means the version appears in an advisory database. It is not proof the code path is reachable or exploitable.</p>
      </div>
      <div>
        <h4>Credential pattern matches (redacted)</h4>
        ${secretRows ? `<table class="grid compact"><thead><tr><th>Rule</th><th>File</th><th>Line</th><th>Value</th></tr></thead><tbody>${secretRows}</tbody></table>` : `<p class="muted">None matched.</p>`}
        <h4>Provenance</h4>
        <div class="tiny">
          ${chip(r.provenance.status === "pass" ? "clean" : r.provenance.status === "fail" ? "blocking" : "info", r.provenance.status)}
          subject ${r.provenance.subjectMatches ? "matches this artifact" : "does not match"} &middot;
          signature ${r.provenance.signatureValid ? "valid for the supplied key" : "not verified"}
          ${r.provenance.builderId ? `<div class="muted">builder.id ${esc(r.provenance.builderId)}</div>` : ""}
          ${r.provenance.keyFingerprint ? `<div class="muted">key ${esc(r.provenance.keyFingerprint.slice(0, 24))}...</div>` : ""}
          <div class="muted">Pinned local key, not a Sigstore trust root: this proves the bundle matches this artifact under the key committed in <code>keys/rbx-demo-public.pem</code>. It does not prove who built it. A public Fulcio/Rekor chain is out of scope here.</div>
        </div>
      </div>
    </div>

    ${npmBlock}
    ${reBlock}
    <h4>Release rules (Conftest)</h4>
    ${r.policy.denies.length || r.policy.warns.length
      ? `<ul class="rules">${r.policy.denies.map((d) => `<li class="deny">${esc(d)}</li>`).join("")}${r.policy.warns.map((w) => `<li class="warn">${esc(w)}</li>`).join("")}</ul>`
      : `<p class="muted">No rule objected.</p>`}

    <h4>Gate decision (policy, current thresholds)</h4>
    <div class="gate ${esc(r.gate.decision)}">${gateChip}<ul>${r.gate.reasons.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>
    <p class="tiny muted">Allow means no blocking archive difference and no denied rule under the thresholds configured for this run. It is not a statement that the artifact is safe: advisory matches above are triaged separately and none of them is proof of exploitability.</p>
  </section>`;
}


/**
 * On a narrow screen every table collapses into stacked cards, which loses the column names.
 * Copy each table's header text onto its cells as data-label so the CSS can print it above the
 * value; a reader on a phone must be able to tell which number is which.
 */
function labelStackedCells(html: string): string {
  return html.replace(/<table class="grid">([\s\S]*?)<\/table>/g, (whole, inner: string) => {
    const head = /<thead>([\s\S]*?)<\/thead>/.exec(inner);
    if (!head?.[1]) return whole;
    const labels = [...head[1].matchAll(/<th[^>]*>([\s\S]*?)<\/th>/g)].map((m) =>
      String(m[1] ?? "")
        .replace(/<[^>]+>/g, "")
        .replace(/&middot;/g, "\u00b7")
        .replace(/&amp;/g, "&")
        .trim(),
    );
    const body = inner.replace(/<tr>([\s\S]*?)<\/tr>/g, (row: string, cells: string) => {
      let i = 0;
      const rewritten = cells.replace(/<td([^>]*)>/g, (tag: string, attrs: string) => {
        if (/colspan/.test(attrs)) return tag;
        const label = i === 0 && /^field$/i.test(labels[0] ?? "") ? "" : (labels[i] ?? "");
        i += 1;
        return label ? `<td${attrs} data-label="${label.replace(/"/g, "&quot;")}">` : tag;
      });
      return `<tr>${rewritten}</tr>`;
    });
    return whole.replace(inner, body);
  });
}

export function renderDashboard(input: DashboardInput): string {
  const blocking = input.releases.reduce((n, r) => n + r.findings.filter((f) => f.severity === "blocking").length, 0);
  const blockedChecks = input.releases.reduce((n, r) => n + r.checks.filter((c) => c.status === "blocked").length, 0);
  const blockedNames = [...new Set(input.releases.flatMap((r) => r.checks.filter((c) => c.status === "blocked").map((c) => c.name)))];
  const blockedReleases = input.releases.filter((r) => r.checks.some((c) => c.status === "blocked")).length;
  const blockedBanner = `<div class="warnbox"><strong>${blockedChecks} blocked check result(s) across ${blockedReleases} release(s):</strong> ${esc(blockedNames.join("; "))}. The tool each one needs is not available here, so those facts are unknown. The release rules treat a blocked check as an unmet requirement, never as a pass.</div>`;
  const envRows = input.environments
    .map(
      (e) => `<tr>
      <td><strong>${esc(e.environment)}</strong></td>
      <td><code>${esc(e.imageId ? shortId(e.imageId) : "none")}</code></td>
      <td>${chip(e.verdict, e.archiveLabel ?? VERDICT_LABEL[e.verdict] ?? e.verdict)}</td>
      <td>${chip(e.remediation.status, REM_LABEL[e.remediation.status] ?? e.remediation.status)}<div class="muted">${esc(e.remediation.detail)}</div></td>
    </tr>`,
    )
    .join("");
  const deployRows = input.deployments
    .map((d) => `<tr><td>${esc(d.environment)}</td><td><code>${esc(shortId(d.imageId))}</code></td><td>${esc(d.at)}</td><td>${esc(d.note ?? "")}</td></tr>`)
    .join("");
  const toolRows = Object.entries(input.tools)
    .map(([name, t]) => `<tr><td>${esc(name)}</td><td>${esc(t.version ?? "not found")}</td><td class="tiny">${esc(t.path ?? "-")}</td></tr>`)
    .join("");
  const controlRows = (input.provenanceControls ?? [])
    .map((c) => `<tr><td>${esc(c.name)}</td><td>${esc(c.expected)}</td><td>${esc(c.observed)}</td><td>${chip(c.status === "pass" ? "clean" : "blocking", c.status)}</td></tr>`)
    .join("");

  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Release Black Box dashboard - ${esc(input.service)}</title>
<style>
:root{--ink:#0f172a;--muted:#5b6779;--line:#dfe4ec;--bg:#f5f7fb;--card:#fff;--blue:#1d4ed8;--red:#b42318;--amber:#b54708;--green:#067647}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:var(--ink);background:var(--bg)}
header{background:linear-gradient(135deg,#0b1f44,#123a7a);color:#fff;padding:26px 32px}
header h1{margin:0 0 6px;font-size:23px}header p{margin:0;opacity:.85;font-size:13px}
.wrap{max-width:1180px;margin:0 auto;padding:22px 20px 56px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin:16px 0;box-shadow:0 1px 2px rgba(15,23,42,.04)}
.cardhead{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;border-bottom:1px solid var(--line);padding-bottom:12px;margin-bottom:12px}
h2{font-size:17px;margin:24px 0 6px}h3{font-size:16px;margin:0 0 4px}h4{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin:18px 0 8px}
.role{font-weight:400;font-size:12px;color:var(--muted);border:1px solid var(--line);border-radius:999px;padding:2px 8px;white-space:nowrap}
.cardhead h3{display:flex;flex-wrap:wrap;align-items:center;gap:6px}
.ids{font-size:11px;color:var(--muted);word-break:break-all}code{font:11px ui-monospace,SFMono-Regular,Menlo,monospace;background:#eef2f9;padding:1px 5px;border-radius:4px}
.chip{display:inline-block;font-size:11px;font-weight:600;padding:3px 9px;border-radius:999px;border:1px solid transparent;white-space:nowrap;margin-right:4px}
.chip.blocking{background:#fdecea;color:var(--red);border-color:#f6c9c4}
.chip.advisory{background:#fff4e5;color:var(--amber);border-color:#f7d9a8}
.chip.info{background:#eef2f9;color:#334155;border-color:#d8e0ee}
.chip.clean,.chip.verified,.chip.not-needed{background:#e7f6ee;color:var(--green);border-color:#b7e3c8}
.chip.attention,.chip.pending-rollout,.chip.unresolved{background:#fff4e5;color:var(--amber);border-color:#f7d9a8}
.chip.unknown,.chip.uninspected{background:#fdecea;color:var(--red);border-color:#f6c9c4}
.facts{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:6px}
.facts>div{border:1px solid var(--line);border-radius:8px;padding:9px 11px}
.facts span{display:block;font-size:11px;color:var(--muted);margin-bottom:3px}.facts strong{font-size:14px}
table.grid{width:100%;border-collapse:collapse;font-size:12.5px}
table.grid th{text-align:left;font-size:10.5px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted);border-bottom:1px solid var(--line);padding:7px 9px}
table.grid td{border-bottom:1px solid var(--line);padding:8px 9px;vertical-align:top}
table.compact td,table.compact th{padding:5px 8px}
.cols2{display:grid;grid-template-columns:1fr 1fr;gap:18px}
.muted{color:var(--muted)}.tiny{font-size:11px}
.sev{display:inline-block;font-size:11px;border-radius:5px;padding:2px 7px;margin:0 4px 4px 0;border:1px solid}
.sev-critical{background:#fdecea;color:#b42318;border-color:#f6c9c4}.sev-high{background:#fef0e6;color:#b54708;border-color:#f7d0b0}
.sev-medium{background:#fff8e1;color:#8a6100;border-color:#f2e0a8}.sev-low,.sev-negligible,.sev-unknown{background:#eef2f9;color:#334155;border-color:#d8e0ee}
ul.rules{margin:0;padding-left:18px;font-size:12.5px}ul.rules li{margin:3px 0}ul.rules li.deny{color:var(--red)}ul.rules li.warn{color:var(--amber)}
.gate{display:flex;gap:14px;align-items:flex-start;border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.gate ul{margin:0;padding-left:18px;font-size:12.5px}
.checkrow{cursor:pointer}
.checkrow:hover td{background:#fbfcfe}
.opener{display:inline-block;margin-left:8px;font-size:10.5px;text-transform:uppercase;letter-spacing:.06em;color:var(--blue);border:1px solid var(--line);border-radius:999px;padding:1px 6px}
.detailrow td{background:#fbfcfe}
.detail{padding:6px 2px}
.gate.block{border-color:#f6c9c4;background:#fff8f7}.gate.review{border-color:#f7d9a8;background:#fffdf7}.gate.allow{border-color:#b7e3c8;background:#f7fdf9}
.summary{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0}
.summary>div{background:#fff;border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.summary .n{font-size:24px;font-weight:700}.summary .l{font-size:12px;color:var(--muted)}
.notice{border-left:4px solid var(--blue);background:#eaf0fe;padding:11px 14px;border-radius:6px;font-size:13px;margin:16px 0}
.warnbox{border-left:4px solid var(--amber);background:#fff8ee;padding:11px 14px;border-radius:6px;font-size:13px;margin:16px 0}
footer{margin-top:26px;font-size:11.5px;color:var(--muted)}
@media(max-width:900px){.facts,.summary{grid-template-columns:1fr 1fr}.cols2{grid-template-columns:1fr}}
@media(max-width:760px){.facts,.summary{grid-template-columns:1fr}header{padding:20px 18px}.wrap{padding:16px 12px 40px}.cardhead{flex-direction:column;gap:10px}
table.grid{display:block;width:100%}table.grid thead{display:none}
table.grid tbody,table.grid tr{display:block}
table.grid tr{border:1px solid var(--line);border-radius:8px;padding:8px 10px;margin:8px 0}
table.grid td{display:block;border:0;padding:3px 0;white-space:normal;word-break:break-word}
table.grid td:first-child{font-weight:600}
table.grid td[data-label]::before{content:attr(data-label);display:block;font-size:10px;letter-spacing:.06em;text-transform:uppercase;color:var(--muted);font-weight:600;margin-bottom:2px}}
</style></head>
<body>
<header>
  <h1>Release Black Box &mdash; ${esc(input.service)}</h1>
  <p>Offline release evidence dashboard &middot; synthetic fixtures &middot; generated ${esc(input.generatedAt)}</p>
</header>
<div class="wrap">
  <div class="summary">
    <div><div class="n">${input.releases.length}</div><div class="l">releases inspected</div></div>
    <div><div class="n">${input.environments.length}</div><div class="l">environments tracked</div></div>
    <div><div class="n" style="color:${blocking ? "var(--red)" : "var(--green)"}">${blocking}</div><div class="l">blocking differences</div></div>
    <div><div class="n" style="color:${blockedChecks ? "var(--amber)" : "var(--green)"}">${blockedChecks}</div><div class="l">blocked checks (not passes)</div></div>
  </div>

  <div class="notice"><strong>What this is.</strong> One record per release, keyed by the image's config digest. Every check attaches its own tool identity, inputs, outputs and limits. A check that could not run says <em>blocked</em>; nothing here converts a missing check into a pass. The gate decision is a policy outcome under the thresholds shown, not a safety verdict: advisory matches are triage items, not proof that anything is exploitable.</div>
  ${blockedChecks ? blockedBanner : ""}

  <h2>Environments</h2>
  <section class="card"><table class="grid"><thead><tr><th>Environment</th><th>Deployed image</th><th>Archive diff verdict</th><th>Remediation</th></tr></thead><tbody>${envRows || `<tr><td colspan="4" class="muted">No deployments recorded.</td></tr>`}</tbody></table></section>

  <h2>Release comparison</h2>
  <section class="card">
  <table class="grid">
    <thead><tr><th>Release</th><th>Default user</th><th>Packages (built-in / SBOM)</th><th>Advisories (total, new)</th><th>Credential matches</th><th>Policy denies</th><th>Gate</th></tr></thead>
    <tbody>
    ${input.releases
      .map(
        (r) => `<tr>
      <td><strong>${esc(r.label)}</strong><div class="tiny muted">${esc(r.revision ?? "")} &middot; ${esc(shortId(r.imageId))}</div></td>
      <td>${chip(r.user.isRoot ? "blocking" : "clean", r.user.raw === "" ? "<implicit root>" : r.user.raw)}</td>
      <td>${r.packages} / ${r.sbomComponents ?? "n/a"}</td>
      <td>${r.vulns.total}${r.vulns.introduced ? ` <span class="tiny muted">(${r.vulns.introduced} new, ${r.vulns.resolved} fixed)</span>` : ""} ${r.vulns.total ? chip(triagePriority(r.vulns.bySeverity, r.vulns.fixable).tone, triagePriority(r.vulns.bySeverity, r.vulns.fixable).label) : ""}</td>
      <td>${r.secrets.length ? chip("advisory", String(r.secrets.length)) : "0"}</td>
      <td>${r.policy.denies.length ? chip("blocking", String(r.policy.denies.length)) : "0"}</td>
      <td>${chip(r.gate.decision === "allow" ? "clean" : r.gate.decision === "review" ? "advisory" : "blocking", GATE_LABEL[r.gate.decision] ?? r.gate.decision)}</td>
    </tr>`,
      )
      .join("")}
    </tbody>
  </table>
  <p class="tiny muted">One row per release against the same approved baseline. Package counts are the built-in reader and the SBOM side by side; "new" and "fixed" are advisory matches added or dropped relative to the baseline scan. A row can be allowed by the rules and still carry advisories: they are triaged separately.</p>
  </section>

  ${input.pairDiff ? `<h2>${esc(input.pairTitle ?? "Two releases, field by field")}</h2>
  <section class="card">
    <p class="tiny muted" style="margin:0 0 8px">${input.pairDiff.changedCount} field(s) differ. Archive diff verdict: ${esc(input.pairDiff.archiveLabel)}. These are facts about the two artifacts, not a judgement that either is safe.</p>
    ${diffTable(input.pairDiff)}
  </section>` : ""}

  ${input.npmChecks?.length
    ? `<h2>Package integrity: where each dependency came from</h2>
  ${input.npmChecks
    .map(
      (n) => `<section class="card">
    <div class="cardhead">
      <div>
        <h3>${esc(n.label)}</h3>
        <div class="ids"><code>${esc(n.project)}</code> &middot; ${esc(n.check.name)}</div>
      </div>
      <div class="right">${checkCell(n.check)}</div>
    </div>
    ${npmTable(n.check)}
  </section>`,
    )
    .join("\n")}
  <p class="tiny muted">Each project above is checked on its own: a lockfile entry with no integrity value, a dependency that resolves anywhere other than the public registry, a package installed but never pinned, an install script, or a name one or two edits from a popular package. A project marked deliberately broken was built that way to show what the findings look like; it is not evidence that ordinary projects fail.</p>`
    : ""}

  <h2>Releases</h2>
  ${input.releases.map(releaseCard).join("\n")}

  <h2>Tools used in this run</h2>
  <section class="card"><table class="grid"><thead><tr><th>Tool</th><th>Version</th><th>Path</th></tr></thead><tbody>${toolRows}</tbody></table>
  <p class="tiny muted">Versions were read from the binaries themselves at run time. A tool that is missing shows "not found", and its check is recorded as blocked.</p></section>

  ${controlRows ? `<h2>Provenance verifier controls</h2><section class="card"><table class="grid"><thead><tr><th>Control</th><th>Expected</th><th>Observed</th><th>Result</th></tr></thead><tbody>${controlRows}</tbody></table>
  <p class="tiny muted">These negative controls show the verifier rejecting what it should reject; a verifier that only ever passes proves nothing.</p></section>` : ""}

  <h2>Deployment ledger (local mock)</h2>
  <section class="card"><table class="grid"><thead><tr><th>Environment</th><th>Image</th><th>Recorded at</th><th>Note</th></tr></thead><tbody>${deployRows || `<tr><td colspan="4" class="muted">Empty ledger.</td></tr>`}</tbody></table>
  <p class="tiny muted">The ledger is a local JSON file written by this demo. It is not connected to CI, a cluster or a registry, and nothing was deployed.</p></section>

  <h2>Limits of this evidence</h2>
  <section class="card"><ul class="rules">${input.limits.map((l) => `<li>${esc(l)}</li>`).join("")}</ul></section>

  <footer>Release Black Box v0.3 &middot; offline artifact inspection &middot; no image executed, no production data, no network calls during inspection.</footer>
</div>
<script>
// Click a check row to open its evidence. No external requests, no dependencies.
document.addEventListener("click", function (e) {
  var row = e.target.closest ? e.target.closest("tr.checkrow") : null;
  if (!row) return;
  var next = row.nextElementSibling;
  if (next && next.classList.contains("detailrow")) next.hidden = !next.hidden;
});
</script>
</body></html>
`;
  return labelStackedCells(html);
}

/** Assemble dashboard rows from stored records, check bundles and scan data. */
export function dashboardReleasesFrom(opts: {
  records: Map<string, ReleaseRecord>;
  bundles: Map<string, CheckBundle>;
  vulnData: Map<string, VulnData>;
  secrets: Map<string, SecretFinding[]>;
  secretsBlocking: boolean;
}): DashboardRelease[] {
  const { records, bundles, vulnData, secrets } = opts;
  const baseline = [...records.values()].find((r) => r.baselineImageId === null) ?? [...records.values()][0];
  const baseVulns = baseline ? vulnData.get(baseline.imageId)?.matches ?? [] : [];
  const out: DashboardRelease[] = [];
  for (const record of [...records.values()].sort((a, b) => a.inspectedAt.localeCompare(b.inspectedAt))) {
    const bundle = bundles.get(record.imageId);
    const vdata = vulnData.get(record.imageId);
    const secretFindings = secrets.get(record.imageId) ?? [];
    const isBaseline = baseline && record.imageId === baseline.imageId;
    const base = record.baselineImageId ? records.get(record.baselineImageId) : undefined;
    const raw = base && !isBaseline ? compareRecords(base, record) : null;
    const diff = diffVulnerabilities(isBaseline ? baseVulns : baseVulns, vdata?.matches ?? []);
    const grypeCheck = bundle?.checks.find((c) => c.id === "grype-vulns");
    const provCheck = bundle?.checks.find((c) => c.id === "provenance");
    const policyCheck = bundle?.checks.find((c) => c.id === "conftest-policy");
    const denies = (policyCheck?.evidence ?? []).filter((e) => e.kind === "deny").map((e) => e.detail);
    const warns = (policyCheck?.evidence ?? []).filter((e) => e.kind === "warn").map((e) => e.detail);
    const extra = extraFindings({
      diff: isBaseline ? { baselineTotal: 0, candidateTotal: 0, introduced: [], resolved: [], persisting: [], baselineAvailable: false } : diff,
      secrets: secretFindings,
      secretsBlocking: opts.secretsBlocking,
      dbAgeDays: (grypeCheck?.facts.dbAgeDays as number | null) ?? null,
    });
    const findings = isBaseline ? extra : raw ? mergeFindings(raw, extra).findings : extra;
    const verdict = findings.some((f) => f.severity === "blocking") ? "blocking" : findings.some((f) => f.severity === "advisory") ? "attention" : "clean";
    const reasons: string[] = [];
    let decision: DashboardRelease["gate"]["decision"] = "allow";
    const required = ["syft-sbom", "grype-vulns", "gitleaks-secrets", "conftest-policy"];
    const blockedChecks = (bundle?.checks ?? []).filter((c) => required.includes(c.id) && c.status !== "pass" && c.status !== "fail");
    if (blockedChecks.length > 0) {
      decision = "block";
      reasons.push(...blockedChecks.map((c) => `required check ${c.id} is ${c.status}: ${c.summary}`));
    }
    if (verdict === "blocking" || denies.length) {
      decision = "block";
      reasons.push(...findings.filter((f) => f.severity === "blocking").map((f) => `${f.rule}: ${f.title}`), ...denies);
    } else if (verdict === "attention" || warns.length) {
      decision = "review";
      reasons.push(...findings.filter((f) => f.severity === "advisory").map((f) => `${f.rule}: ${f.title}`), ...warns);
    }
    if (!reasons.length) reasons.push("no blocking difference, no denied rule");
    out.push({
      label: record.config.sourceRevision === "fixture-b1" ? "Release B" : record.config.sourceRevision === "fixture-c1" ? "Release C" : record.config.sourceRevision === "fixture-d1" ? "Release D" : record.config.sourceRevision === "fixture-a1" ? "Release A" : `Release ${shortId(record.imageId)}`,
      role: isBaseline ? "approved baseline" : record.config.sourceRevision === "fixture-c1" ? "corrected candidate" : "candidate",
      imageId: record.imageId,
      revision: record.config.sourceRevision,
      format: record.format,
      layers: record.layerCount,
      user: { raw: record.config.defaultUser, isRoot: record.config.userIsRoot, kind: record.config.userKind },
      packages: record.inventory.packages.length,
      sbomComponents: (bundle?.checks.find((c) => c.id === "syft-sbom")?.facts.components as number | null) ?? null,
      checks: bundle?.checks ?? [],
      verdict,
      archiveLabel: raw ? diffLabel(raw) : isBaseline ? "Approved reference" : "No baseline comparison",
      archiveName: record.archiveName ?? null,
      findings,
      vulns: {
        total: vdata?.matches.length ?? 0,
        bySeverity: (grypeCheck?.facts.bySeverity as Record<string, number>) ?? {},
        fixable: Number(grypeCheck?.facts.fixable ?? 0),
        introduced: diff.introduced.length,
        resolved: diff.resolved.length,
        dbBuilt: vdata?.dbBuilt ?? null,
        dbAgeDays: vdata?.dbAgeDays ?? null,
        top: sortBySeverity(vdata?.matches ?? []),
      },
      secrets: secretFindings,
      provenance: {
        status: provCheck?.status ?? "absent",
        subjectMatches: Boolean(provCheck?.facts.subjectMatches),
        signatureValid: Boolean(provCheck?.facts.signatureValid),
        builderId: (provCheck?.facts.builderId as string | null) ?? null,
        keyFingerprint: (provCheck?.facts.keyFingerprint as string | null) ?? null,
      },
      policy: { denies, warns },
      gate: { decision, reasons },
    });
  }
  return out;
}
