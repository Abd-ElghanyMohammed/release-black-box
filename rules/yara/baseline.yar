// Organisation baseline rules for Release Black Box.
//
// These are examples, not a detection product. Each rule is an indicator: a match means "a
// human should look at this file", never "this artifact is malicious". Keep the folder under
// version control; the check records a sha256 of the rule files it used so a verdict can be
// tied to the exact rules that produced it.

rule rbx_demo_marker {
  meta:
    author = "Release Black Box demo"
    severity = "medium"
    description = "Demo marker string. Present in the synthetic secrets-demo release so the rule path can be seen working end to end."
  strings:
    $marker = "rbx-demo-release" ascii nocase
  condition:
    $marker
}

rule rbx_reverse_shell_string {
  meta:
    author = "Release Black Box demo"
    severity = "high"
    description = "Shell one-liner shapes commonly used to hand a shell to a remote host. A match is a lead, not a verdict."
  strings:
    $a = "nc -e /bin/sh" ascii
    $b = "/bin/sh -i" ascii
    $c = "bash -i >& /dev/tcp/" ascii
  condition:
    any of them
}
