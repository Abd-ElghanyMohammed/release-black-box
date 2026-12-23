import type { ReleaseRecord } from "./model.js";
import { shortId } from "./model.js";
import { compareRecords, evaluateEnvironments, type Deployment } from "./analyze.js";
import { renderReport, type ReportEntry } from "./report.js";

/** Assemble the per-release comparison report used by the CLI and the demo pipeline. */
export function buildReport(
  service: string,
  fixtureId: string,
  records: Map<string, ReleaseRecord>,
  deployments: Deployment[],
  generatedAt: string,
  inventoryMethod: string,
  extraLimits: string[] = [],
): string {
  const byRevision = (rev: string) => [...records.values()].find((r) => r.config.sourceRevision === rev);
  const baseline = byRevision("fixture-a1") ?? [...records.values()].find((r) => r.baselineImageId === null);
  const entries: ReportEntry[] = [];
  if (baseline) entries.push({ label: "Release A", role: "approved baseline", record: baseline });
  const others = [...records.values()]
    .filter((r) => r.imageId !== baseline?.imageId && r.baselineImageId)
    .sort((a, b) => a.inspectedAt.localeCompare(b.inspectedAt));
  for (const record of others) {
    const base = records.get(record.baselineImageId!);
    if (!base) continue;
    const revision = record.config.sourceRevision ?? "";
    const label =
      revision === "fixture-b1" ? "Release B" : revision === "fixture-c1" ? "Release C" : revision === "fixture-d1" ? "Release D" : `Release ${shortId(record.imageId)}`;
    const role = revision === "fixture-c1" ? "corrected candidate" : "candidate";
    entries.push({ label, role, record, cmp: compareRecords(base, record) });
  }
  const environments = evaluateEnvironments(deployments, records, ["staging"]);
  return renderReport({
    service,
    fixtureId,
    generatedAt,
    entries,
    environments,
    deployments,
    limits: [
      "Identity is the configured default in the image config (config.User). A deployment override is read from the manifest only when one is supplied; the cluster's enforcement is not observed.",
      "Package inventory is built from files inside the image (npm lockfile, dpkg status). It reports what shipped in those files; it is not a CVE verdict and does not prove a package is exploitable or reachable.",
      "The deployment ledger is a local JSON file written for this demo. Nothing was deployed, published or executed; the images were read as archives only.",
      "A clean build does not prove a rollout: remediation is only marked verified when the environment's recorded image ID matches an inspected, blocking-free release.",
      ...extraLimits,
    ],
    inventoryMethod,
  });
}
