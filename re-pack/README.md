# RE pack (optional)

The base Release Black Box CLI is one Node binary and needs nothing here. This pack adds the five
checks that need a heavier runtime. Each one follows the same contract as the core checks: it
reports `pass`, `fail`, `skipped`, `blocked` or `error` **with a coverage count**, and every finding
carries the rule id, the file, the offset or address, the tool and rules version, and the sha256 of
the input.

| Check | Tool | Version used here | What it reads | Result in the sample run |
| --- | --- | --- | --- | --- |
| `unblob-unpack` | unblob | 26.6.4 | containers inside the image's files, unpacked recursively into a staging directory | 4 files examined, 3 containers (elf64, gzip, tar), 1 unidentified file measured at 7.95 bits/byte |
| `blint-binaries` | blint | 4.2.0 | ELF/PE/Mach-O headers, hardening flags, imports | 2 of 2 units analysed, 1 finding on the baseline (`CHECK_ABI_FLOOR`) and 4 on the weak build (`CHECK_NX`, `CHECK_PIE`, `CHECK_CANARY`, `CHECK_ABI_FLOOR`) |
| `yara-rules` | YARA-X (`yr`) | 1.25.0 | bytes in the image's files and in everything unblob extracted | 1 rule file, `sha256:77c774415ae85d97`, 1 match (`rbx_demo_marker` over `etc/rbx/agent.conf`) |
| `capa-capabilities` | capa | 10.0.0 | binaries that blint or malcontent already flagged, one at a time | 1 of 1 flagged binary analysed, 6 rules matched, ATT&CK T1082 and T1033, MBC C0016, C0050, C0047, E1082 |
| `malcontent-capabilities` | malcontent | none | static capability indicators | **blocked** - upstream publishes no binary and building it needs the YARA-X C API; the adapter has never run against the real tool |

Order matters. unblob runs first, and YARA then scans both the image's own files and the extraction
tree, so a rule can match a file that only existed inside an archive.

Nothing in the pack executes an image, unpacks it into a container, or calls the network during a
scan. Files are written to a temporary directory and read as bytes.

## Install

Linux / macOS:

```bash
python3 -m pip install --user blint flare-capa unblob
# YARA-X: download the yr binary for your platform from the YARA-X releases page
sudo install -m 0755 yr /usr/local/bin/yr
```

Windows (PowerShell):

```powershell
py -m pip install --user blint flare-capa unblob
# download yara-x-<version>-x86_64-pc-windows-msvc.zip from the YARA-X releases page,
# unzip it, and add the folder containing yr.exe to PATH
```

Or let the entry point do it: `run.cmd repack` on Windows, `node scripts/rbx.mjs repack` anywhere.
It installs the three Python tools for the current user, downloads the YARA-X release for the
platform into `tools/bin`, and then prints `doctor` so you can see what it got. That is the only
command in the project that uses the network, and it uses it once.

capa needs its rules. They are vendored at `re-pack/rules/capa` (1,059 rule files from
[mandiant/capa-rules](https://github.com/mandiant/capa-rules)) and pinned by a hash of the tree,
which every capa finding records. `--capa-rules <dir>` overrides them if you have your own set.

## Use

```bash
rbx checks image.tar --service checkout-api --out out/checks --tools /path/to/tools --re
rbx pipeline --out out/demo --tools /path/to/tools --policies policies --re --yara-rules rules/yara
```

`--re` (or `RBX_RE=1`) turns the pack on. Without it the five checks are recorded as `absent` and
the policy document says `re_pack: false`, so nothing silently looks clean.

## What a finding carries

Every finding from these checks is a row with the rule or check id, the file path, the offset or
address (null when the tool reports only a file - blint, YARA-X and capa all do), the tool and
rules version, and the sha256 of the input file. The same facts are exposed to the Rego rules under
`input.checks.binaries`, `input.checks.yara`, `input.checks.capa`, `input.checks.unblob` and
`input.checks.capabilities`, so a finding can be a policy rule instead of a paragraph in a report.

capa findings also carry the ATT&CK and MBC ids that belong to that specific rule, per finding -
not a list attached to the check as a whole.

## Cost, and the caps that keep it honest

These tools are slow, so the pack is bounded and says what it did not look at:

- **unblob** starts a process per file. Files under 256 bytes are not handed to it, and the count
  is reported as a limit (19 of 23 files on the demo image). At most 200 files per image.
- **capa** only runs on binaries another check already flagged, worst severity first, at most 5 per
  image, 180 seconds per binary. A timeout or the cap is `skipped` with the reason.
- **blint** reads headers only; it does not disassemble. Its findings are per binary, so `offset`
  is always null.
- A check that analysed nothing is `skipped` or `blocked`, never `pass`.

## Limits you should not paper over

- **malcontent is unverified here.** Upstream publishes no binary release (the v1.28.5 release has
  a tag and no assets), and building it from source needs Go 1.27.3+, cgo and the YARA-X C API
  (`yara_x_capi` via pkg-config, itself a Rust build). The adapter is written against the
  documented interface and tested against a fixture document, so it is one binary away from
  working - but until then its row is `blocked` and the rule `RBX-POLICY-CAPABILITIES-UNTESTED`
  fires. Do not read it as "no capability indicators".
- **A YARA match is an indicator.** The demo rules match a marker string on purpose; that proves
  the path works, not that anything is malicious.
- **A capability is behaviour the code can perform**, not proof that it does. ATT&CK and MBC ids
  come from the rule's own metadata.
- **High entropy is a reason to look**, not a verdict: encrypted or packed data looks like this,
  and so does compressed media.
- Coverage is per check and printed next to the finding count, because a check that read nothing
  must never look like a pass.
