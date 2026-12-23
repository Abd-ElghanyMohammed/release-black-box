/**
 * One normalized check record. Every check that runs against a release writes one of
 * these, and every one of them carries its own tool identity, inputs and limits so a
 * reader can tell "the tool said pass" from "the tool never ran".
 */
export const STATUS_LABEL = {
    pass: "Passed",
    fail: "Failed",
    blocked: "Blocked",
    error: "Error",
    absent: "Not run",
    skipped: "Skipped (nothing to analyse)",
};
export function checkById(bundle, id) {
    return bundle?.checks.find((c) => c.id === id);
}
export function statusOf(bundle, id) {
    return checkById(bundle, id)?.status ?? "absent";
}
