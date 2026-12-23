# RE pack (optional)

The base Release Black Box CLI is one Node binary and needs nothing here. This pack adds the
three static analysis checks that need a heavier runtime:

| Check | Tool | What it reads | Verified in this build |
| --- | --- | --- | --- |
| `blint-binaries` | blint | ELF/PE/Mach-O headers, hardening flags, imports | 4.2.0, real run, 1 of 1 unit analysed |
| `yara-rules` | YARA-X (`yr`) | bytes in the image's files, matched against your rules | 1.25.0, real run |
| `malcontent-capabilities` | malcontent | static capability indicators | **blocked** - no Linux release binary exists upstream, never run against the real tool |

Nothing in the pack executes an image, unpacks it into a container, or calls the network during a
scan. The binaries inside the artifact are written to a temporary directory and read as files.

## Install

Linux / macOS:

```bash
python3 -m pip install --user blint          # 4.2.0
# YARA-X: download the yr binary for your platform from the YARA-X releases page
sudo install -m 0755 yr /usr/local/bin/yr    # or put it on PATH yourself
```

Windows (PowerShell):

```powershell
py -m pip install --user blint
# download yara-x-<version>-x86_64-pc-windows-msvc.zip from the YARA-X releases page,
# unzip it, and add the folder that contains yr.exe to PATH
```

Then check what the CLI can see:

```bash
rbx doctor --tools /path/to/tools        # lists every tool, its version and where it was found
```

`rbx doctor` prints `blocked` for anything missing. That is the honest state, not an error.

## Use

```bash
rbx checks image.tar --service checkout-api --out out/checks --tools /path/to/tools --re
rbx pipeline --out out/demo --tools /path/to/tools --policies policies --re --yara-rules rules/yara
```

`--re` (or `RBX_RE=1`) is what turns the pack on. Without it the three checks are recorded as
`absent` and the policy document says the pack did not run.

## What a finding carries

Every finding from these checks is a row with: the rule or check id, the file path, offset or
address (null when the tool does not report one - blint and YARA-X report a file, not an offset),
the tool and rules version, and the sha256 of the input file. The same facts are exposed to the
Rego rules under `input.checks.binaries`, `input.checks.yara` and `input.checks.capabilities`, so a
finding can be expressed as a policy fact rather than a paragraph in a report.

## Limits you should not paper over

- malcontent is unverified here. Its check reports `blocked`, and the policy rule
  `RBX-POLICY-CAPABILITIES-UNTESTED` fires. Do not read that row as "no capability indicators".
- A YARA match is an indicator. The demo rule set matches a marker string on purpose; that proves
  the path works, not that anything is malicious.
- Coverage is per check. `analysed 1 of 1` is printed next to the finding count because a check
  that read nothing must never look like a pass.
