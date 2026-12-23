package rbx

import rego.v1

# Release rules for one artifact. Every fact below comes from the normalized release
# document, which is assembled from the checks that actually ran. A check that did not
# run is reported as blocked/absent and fails the rules that require it; nothing here
# treats a missing check as a pass.

# --- identity ---------------------------------------------------------------

deny contains msg if {
	input.release.user.is_root
	not input.deployment.override_verified
	msg := sprintf("RBX-POLICY-ROOT: image %s defaults to root (config.User=%q) and no verified non-root deployment override is recorded", [input.release.image_id, input.release.user.raw])
}

warn contains msg if {
	input.release.user.is_root
	input.deployment.override_verified
	msg := sprintf("RBX-POLICY-ROOT-OVERRIDE: image %s defaults to root but the deployment manifest asks for a non-root identity (runAsUser=%s runAsNonRoot=%s); the manifest is intent, not enforcement", [input.release.image_id, sprintf("%v", [input.deployment.run_as_user]), sprintf("%v", [input.deployment.run_as_non_root])])
}

# --- inventory and evidence -------------------------------------------------

deny contains msg if {
	input.release.inventory.packages == 0
	input.release.inventory.sbom_components == 0
	msg := "RBX-POLICY-INVENTORY: no packages were inventoried by the built-in reader or by the SBOM, so what shipped in this artifact is unknown"
}

warn contains msg if {
	input.release.inventory.packages == 0
	input.release.inventory.sbom_components > 0
	msg := sprintf("RBX-POLICY-INVENTORY-SOURCE: the built-in reader found no packages for this artifact; the inventory relies on the SBOM (%d components), so the two sources cannot be cross-checked", [input.release.inventory.sbom_components])
}

deny contains msg if {
	input.checks.sbom.status != "pass"
	msg := sprintf("RBX-POLICY-SBOM: the SBOM check is %q; the inventory has not been confirmed by an external cataloguer", [input.checks.sbom.status])
}

deny contains msg if {
	some f in input.baseline.blocking_findings
	msg := sprintf("RBX-POLICY-BASELINE: unresolved blocking difference against the approved baseline: %s", [f])
}

# --- vulnerability data -----------------------------------------------------

warn contains msg if {
	input.checks.vulns.status != "pass"
	msg := sprintf("RBX-POLICY-VULN-SCAN: the advisory check is %q; the artifact has not been matched against a vulnerability database", [input.checks.vulns.status])
}

warn contains msg if {
	not is_null(input.checks.vulns.db_age_days)
	input.checks.vulns.db_age_days > 7
	msg := sprintf("RBX-POLICY-DB-STALE: the vulnerability database is %d day(s) old; a scan against stale data is not evidence of cleanliness", [input.checks.vulns.db_age_days])
}

warn contains msg if {
	input.checks.vulns.status == "pass"
	is_null(input.checks.vulns.db_built)
	msg := "RBX-POLICY-DB-UNKNOWN: the advisory scan ran but its database snapshot date could not be read, so a stale-database check cannot be made"
}

warn contains msg if {
	input.checks.vulns.introduced > 0
	msg := sprintf("RBX-POLICY-VULN-NEW: %d advisory match(es) are new compared with the approved baseline", [input.checks.vulns.introduced])
}

# --- shipped credentials ----------------------------------------------------

warn contains msg if {
	input.checks.secrets.status != "pass"
	msg := sprintf("RBX-POLICY-SECRETS: the credential scan is %q", [input.checks.secrets.status])
}

warn contains msg if {
	count(input.checks.secrets.findings) > 0
	msg := sprintf("RBX-POLICY-SECRETS-FOUND: %d credential pattern match(es) inside the image files; values were discarded, review the recorded paths", [count(input.checks.secrets.findings)])
}

# --- provenance -------------------------------------------------------------

warn contains msg if {
	input.checks.provenance.status != "pass"
	msg := sprintf("RBX-POLICY-PROVENANCE: provenance is %q, so the artifact's build origin is unverified", [input.checks.provenance.status])
}

# --- binary and capability checks (v0.3 RE pack) ---------------------------

deny contains msg if {
	input.policy.re_pack
	input.checks.yara.status == "pass"
	input.checks.yara.critical > 0
	msg := sprintf("RBX-POLICY-YARA-CRITICAL: %d organisation YARA rule match(es) at critical severity", [input.checks.yara.critical])
}

warn contains msg if {
	input.policy.re_pack
	input.checks.yara.status != "pass"
	msg := sprintf("RBX-POLICY-YARA: the YARA rule check is %q, so the organisation's rules were not applied", [input.checks.yara.status])
}

warn contains msg if {
	input.policy.re_pack
	input.checks.yara.status == "pass"
	input.checks.yara.matches > 0
	input.checks.yara.critical == 0
	msg := sprintf("RBX-POLICY-YARA-MATCH: %d organisation YARA rule match(es); indicators, not proof of malice", [input.checks.yara.matches])
}

warn contains msg if {
	input.policy.re_pack
	input.checks.binaries.status != "pass"
	msg := sprintf("RBX-POLICY-BINARIES: the binary analysis is %q, so hardening of the shipped binaries is unknown", [input.checks.binaries.status])
}

warn contains msg if {
	input.policy.re_pack
	input.checks.binaries.status == "pass"
	input.checks.binaries.critical > 0
	msg := sprintf("RBX-POLICY-BINARY-CRITICAL: %d critical binary hardening finding(s); an executable stack or a missing NX segment is a real defect, but confirm it on the built artifact before you block on it", [input.checks.binaries.critical])
}

warn contains msg if {
	input.policy.re_pack
	input.checks.binaries.status == "pass"
	input.checks.binaries.coverage.analysed < input.checks.binaries.coverage.attempted
	msg := sprintf("RBX-POLICY-BINARY-COVERAGE: only %d of %d binary unit(s) could be analysed", [input.checks.binaries.coverage.analysed, input.checks.binaries.coverage.attempted])
}

warn contains msg if {
	input.policy.re_pack
	input.checks.capabilities.status != "pass"
	msg := sprintf("RBX-POLICY-CAPABILITIES: the capability check is %q", [input.checks.capabilities.status])
}

warn contains msg if {
	input.policy.re_pack
	input.checks.capabilities.untested
	msg := "RBX-POLICY-CAPABILITIES-UNTESTED: the malcontent adapter has not been exercised against the real binary"
}

warn contains msg if {
	input.policy.re_pack
	input.checks.capa.status != "pass"
	msg := sprintf("RBX-POLICY-CAPA: the capability check is %q, so the flagged binaries were not analysed for behaviour", [input.checks.capa.status])
}

warn contains msg if {
	input.policy.re_pack
	input.checks.capa.status == "pass"
	input.checks.capa.findings > 0
	msg := sprintf("RBX-POLICY-CAPABILITY: %d capability finding(s); ATT&CK %v. These are behaviours the code can perform, not proof that it does", [input.checks.capa.findings, concat(", ", input.checks.capa.attack)])
}

warn contains msg if {
	input.policy.re_pack
	input.checks.capa.status == "pass"
	input.checks.capa.coverage.analysed < input.checks.capa.coverage.attempted
	msg := sprintf("RBX-POLICY-CAPA-COVERAGE: only %d of %d flagged binar(y|ies) were analysed; the rest are skipped with a reason", [input.checks.capa.coverage.analysed, input.checks.capa.coverage.attempted])
}

warn contains msg if {
	input.policy.re_pack
	input.checks.unblob.status != "pass"
	msg := sprintf("RBX-POLICY-UNBLOB: the archive extraction check is %q, so nested content was not examined", [input.checks.unblob.status])
}

warn contains msg if {
	input.policy.re_pack
	input.checks.unblob.high_entropy_chunks > 0
	msg := sprintf("RBX-POLICY-ENTROPY: %d unidentified chunk(s) at or above 7.2 bits/byte (highest %v); encrypted or packed data looks like this, and so does compressed media", [input.checks.unblob.high_entropy_chunks, input.checks.unblob.max_entropy_bits])
}

warn contains msg if {
	input.policy.re_pack
	count(input.checks.unblob.missing_dependencies) > 0
	msg := sprintf("RBX-POLICY-UNBLOB-DEPS: extractor dependencies missing (%v), so some formats were not unpacked", [concat(", ", input.checks.unblob.missing_dependencies)])
}
