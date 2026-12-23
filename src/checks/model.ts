/**
 * One normalized check record. Every check that runs against a release writes one of
 * these, and every one of them carries its own tool identity, inputs and limits so a
 * reader can tell "the tool said pass" from "the tool never ran".
 */

export type CheckStatus = "pass" | "fail" | "blocked" | "error" | "absent" | "skipped";

export type CheckCategory = "inventory" | "vulnerability" | "policy" | "secrets" | "provenance" | "deployment";

export interface CheckEvidence {
  kind: string;
  detail: string;
}

/** What a check actually managed to look at. A check that analysed nothing is not a pass. */
export interface CheckCoverage {
  attempted: number;
  analysed: number;
  skipped: { target: string; reason: string }[];
  failed: { target: string; reason: string }[];
}

export interface CheckResult {
  id: string;
  name: string;
  category: CheckCategory;
  status: CheckStatus;
  summary: string;
  tool: { name: string; version: string | null; origin: "external" | "builtin" };
  startedAt: string;
  durationMs: number;
  facts: Record<string, unknown>;
  evidence: CheckEvidence[];
  inputs: { path: string; sha256?: string }[];
  outputs: { path: string; sha256?: string }[];
  notes: string[];
  coverage?: CheckCoverage;
}

export interface CheckBundle {
  imageId: string;
  service: string;
  generatedAt: string;
  tools: Record<string, { version: string | null; path: string | null }>;
  checks: CheckResult[];
}

export const STATUS_LABEL: Record<CheckStatus, string> = {
  pass: "Passed",
  fail: "Failed",
  blocked: "Blocked",
  error: "Error",
  absent: "Not run",
  skipped: "Skipped (nothing to analyse)",
};

export function checkById(bundle: CheckBundle | undefined, id: string): CheckResult | undefined {
  return bundle?.checks.find((c) => c.id === id);
}

export function statusOf(bundle: CheckBundle | undefined, id: string): CheckStatus {
  return checkById(bundle, id)?.status ?? "absent";
}
