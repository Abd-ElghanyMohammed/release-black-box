/**
 * One finding from a reverse-engineering check, in the shape the rest of the product expects:
 * a rule, a target, an offset or address where the tool gives one, the tool and rules versions,
 * and the hash of the input the finding came from. Nothing here is a verdict on its own.
 */
export function summarize(findings) {
    const bySeverity = {};
    for (const f of findings)
        bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;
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
export function findingId(checkId, ruleId, file, offset) {
    return `${checkId}:${ruleId}:${file}:${offset ?? "-"}`;
}
export function normalizeSeverity(value) {
    const v = (value ?? "").toLowerCase();
    if (v === "critical")
        return "critical";
    if (v === "high" || v === "error")
        return "high";
    if (v === "medium" || v === "warning" || v === "warn")
        return "medium";
    if (v === "low")
        return "low";
    return "info";
}
