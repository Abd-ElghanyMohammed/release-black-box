#!/usr/bin/env node
/**
 * Normalise machine-specific paths in a published report.
 *
 * The reports in `reports/demo` are real output, so they carry the absolute paths of the machine
 * that produced them: the temp scan directory, the tool install locations, the output directory.
 * Those are noise in a public sample and, in the case of a home directory, somebody's username.
 *
 * This rewrites only those paths, and adds a visible note saying it did. It does not touch a
 * single number, check status, finding or verdict - if it did, the sample would stop being
 * evidence.
 *
 *   node scripts/sanitize-report.mjs <in.html> <out.html> [--root <repo root>]
 */
import { readFileSync, writeFileSync } from "node:fs";
import { resolve, relative, isAbsolute } from "node:path";
import { homedir } from "node:os";

const [input, output] = process.argv.slice(2).filter((a) => !a.startsWith("--"));
const rootArg = process.argv.indexOf("--root");
const root = rootArg > -1 ? resolve(process.argv[rootArg + 1]) : resolve(import.meta.dirname, "..");

if (!input || !output) {
  console.error("usage: node scripts/sanitize-report.mjs <in.html> <out.html> [--root <repo root>]");
  process.exit(1);
}

const note =
  '<div class="notice" style="margin-bottom:16px"><strong>Published sample.</strong> ' +
  "Machine-specific paths were normalised for publication (home directory, temp scan directory, " +
  "output directory). No check status, count, finding or verdict was changed.</div>";

let html = readFileSync(input, "utf8");
const before = html;

const replaceAll = (haystack, needle, replacement) => (needle ? haystack.split(needle).join(replacement) : haystack);

// 1. The temp directory the image filesystem is materialised into: /tmp/rbx-scan-XXXXXX
html = html.replace(/\/tmp\/rbx-scan-[A-Za-z0-9]+/g, "/tmp/rbx-scan");

// 2. The output directory used for this run: /tmp/rbx-vN/...
html = html.replace(/\/tmp\/rbx-v\d+/g, "reports/demo");

// 3. The home directory, in any tool path.
for (const home of new Set([homedir(), "/home/sandbox", "/root", process.env.USERPROFILE].filter(Boolean))) {
  html = replaceAll(html, home, "~");
}

// 4. The repository root, so evidence shows `policies/...` rather than an absolute path.
html = replaceAll(html, root, ".");
// A trailing "/." reads badly; collapse "./x" to "x" inside code spans and text alike.
html = html.replace(/>\.\/([A-Za-z0-9_.-])/g, ">$1").replace(/(^|[\s"'(])\.\/([A-Za-z0-9_.-])/g, "$1$2");

// 5. Anything else that is still an absolute path from this machine.
html = html.replace(/\/workspace\/[A-Za-z0-9_./-]+/g, (m) => {
  const rel = relative(root, m);
  return rel && !rel.startsWith("..") && !isAbsolute(rel) ? rel : "<path>";
});

if (!html.includes("Published sample.")) {
  html = html.replace(/(<body[^>]*>)/i, `$1\n${note}`);
}

writeFileSync(output, html);
const changed = before === html ? "no path needed normalising" : "paths normalised";
console.log(`${output}: ${changed} (${html.length} bytes)`);
