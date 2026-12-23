/**
 * One finding from a reverse-engineering check, in the shape the rest of the product expects:
 * a rule, a target, an offset or address where the tool gives one, the tool and rules versions,
 * and the hash of the input the finding came from. Nothing here is a verdict on its own.
 */

export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";

export interface FindingRecord {
  /** Stable id within a check: rule + target + offset. */
  id: string;
  checkId: string;
  ruleId: string;
  title: string;
  severity: FindingSeverity;
  file: string;
  offset: number | null;
  address: string | null;
  tool: string;
  toolVersion: string | null;
  rulesVersion: string | null;
  inputSha256: string | null;
  detail: string;
  /** Framework ids this specific finding maps to, when the tool provides them. */
  attack?: string[];
  mbc?: string[];
}

export interface RefCheckFacts {
  findings: number;
  bySeverity: Record<string, number>;
  rules: string[];
  /** Compact, Rego-friendly form: every finding appears here. */
  items: {
    rule: string;
    file: string;
    severity: string;
    offset: number | null;
    address: string | null;
    tool: string;
    input_sha256: string | null;
    /** Set by checks that map a finding to framework ids (capa): the ids belong to this rule. */
    attack?: string[];
    mbc?: string[];
  }[];
}

export function summarize(findings: FindingRecord[]): RefCheckFacts {
  const bySeverity: Record<string, number> = {};
  for (const f of findings) bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
  return {
    findings: findings.length,
    bySeverity,
    rules: [...new Set(findings.map((f) => f.ruleId))].sort(),
    items: findings.slice(0, 500).map((f) => ({
      rule: f.ruleId,
      file: f.file,
      severity: f.severity,
      offset: f.offset,
      address: f.address,
      tool: f.tool,
      input_sha256: f.inputSha256,
      ...(f.attack?.length ? { attack: f.attack } : {}),
      ...(f.mbc?.length ? { mbc: f.mbc } : {}),
    })),
  };
}

export function findingId(checkId: string, ruleId: string, file: string, offset: number | null): string {
  return `${checkId}:${ruleId}:${file}:${offset ?? "-"}`;
}

export function normalizeSeverity(value: string | undefined): FindingSeverity {
  const v = (value ?? "").toLowerCase();
  if (v === "critical") return "critical";
  if (v === "high" || v === "error") return "high";
  if (v === "medium" || v === "warning" || v === "warn") return "medium";
  if (v === "low") return "low";
  return "info";
}
