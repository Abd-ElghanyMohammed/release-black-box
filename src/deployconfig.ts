import { existsSync, readFileSync } from "node:fs";

/**
 * Read the effective runtime identity a deployment manifest asks for.
 *
 * This is a deliberately small line scanner for the parts of a Kubernetes manifest that
 * matter here (`image`, `securityContext.runAsUser`, `securityContext.runAsNonRoot`).
 * It is not a YAML parser and does not claim to be: it ignores everything else, and it
 * says so in `notes`, so a value it could not see is never reported as a value it found.
 */

export interface DeploymentIntent {
  file: string;
  kind: string | null;
  name: string | null;
  images: string[];
  runAsUser: number | null;
  runAsNonRoot: boolean | null;
  overrideVerified: boolean;
  containers: { name: string | null; image: string | null; runAsUser: number | null; runAsNonRoot: boolean | null }[];
  notes: string[];
}

interface Line {
  indent: number;
  key: string;
  value: string;
  item?: boolean;
}

function scan(text: string): Line[] {
  const out: Line[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, "");
    if (!line.trim() || /^\s*#/.test(line) || /^\s*---\s*$/.test(line)) continue;
    const item = /^(\s*)-\s+(.*)$/.exec(line);
    if (item) {
      const inner = /^([A-Za-z0-9_.\-\/]+):\s*(.*)$/.exec(item[2]);
      if (inner) out.push({ indent: item[1].length + 2, key: inner[1], value: inner[2].trim().replace(/^["']|["']$/g, ""), item: true } as Line);
      continue;
    }
    const m = /^(\s*)([A-Za-z0-9_.\-\/]+):\s*(.*)$/.exec(line);
    if (!m) continue;
    out.push({ indent: m[1].length, key: m[2], value: m[3].trim().replace(/^["']|["']$/g, "") });
  }
  return out;
}

/** Read the deployment intent from a manifest file. Returns null when the file is absent. */
export function readDeploymentManifest(path: string | null): DeploymentIntent | null {
  if (!path || !existsSync(path)) return null;
  return parseDeploymentManifest(readFileSync(path, "utf8"), path);
}

export function parseDeploymentManifest(text: string, file: string): DeploymentIntent {
  const lines = scan(text);
  const intent: DeploymentIntent = {
    file,
    kind: null,
    name: null,
    images: [],
    runAsUser: null,
    runAsNonRoot: null,
    overrideVerified: false,
    containers: [],
    notes: [
      "Read with a line scanner for image / runAsUser / runAsNonRoot only; other manifest content is ignored, and this is not a general YAML parser.",
      "An override recorded here is what the manifest asks for, not what the cluster enforced.",
    ],
  };

  let current: { name: string | null; image: string | null; runAsUser: number | null; runAsNonRoot: boolean | null } | null = null;
  const stack: { key: string; indent: number }[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    while (stack.length && stack[stack.length - 1].indent >= line.indent) stack.pop();
    const parentKeys = stack.map((s) => s.key);
    const inContainer = parentKeys.includes("containers") || parentKeys.includes("initContainers");

    if (line.key === "kind" && intent.kind === null) intent.kind = line.value;
    if (line.key === "name" && intent.name === null) intent.name = line.value;
    if (line.key === "image" && line.value) {
      intent.images.push(line.value);
      if (current) current.image = line.value;
    }
    if (line.key === "containers" || line.key === "initContainers") {
      // A new container list begins; the next "- name:" starts a container.
    }
    if (line.key === "name" && inContainer && line.value) {
      current = { name: line.value, image: null, runAsUser: null, runAsNonRoot: null };
      intent.containers.push(current);
    }
    if (line.key === "securityContext") {
      stack.push({ key: "securityContext", indent: line.indent });
      continue;
    }
    if (line.key === "runAsUser" && parentKeys.includes("securityContext")) {
      const n = Number(line.value);
      if (Number.isFinite(n)) {
        if (current && inContainer) current.runAsUser = n;
        else intent.runAsUser = n;
      }
    }
    if (line.key === "runAsNonRoot" && parentKeys.includes("securityContext")) {
      const b = line.value === "true" ? true : line.value === "false" ? false : null;
      if (b !== null) {
        if (current && inContainer) current.runAsNonRoot = b;
        else intent.runAsNonRoot = b;
      }
    }
    stack.push({ key: line.key, indent: line.indent });
  }

  // A container-level value is what the container actually asks for, so it becomes the
  // manifest-level value when the pod-level securityContext did not set one.
  if (intent.runAsUser === null) {
    const fromContainer = intent.containers.find((c) => c.runAsUser !== null);
    if (fromContainer) intent.runAsUser = fromContainer.runAsUser;
  }
  if (intent.runAsNonRoot === null) {
    const fromContainer = intent.containers.find((c) => c.runAsNonRoot !== null);
    if (fromContainer) intent.runAsNonRoot = fromContainer.runAsNonRoot;
  }

  const containerOverride = intent.containers.some((c) => c.runAsNonRoot === true || (c.runAsUser !== null && c.runAsUser > 0));
  intent.overrideVerified = intent.runAsNonRoot === true || (intent.runAsUser !== null && intent.runAsUser > 0) || containerOverride;
  if (intent.images.length === 0) intent.notes.push("no image reference was found in the manifest");
  if (intent.runAsUser === null && intent.runAsNonRoot === null && !containerOverride) {
    intent.notes.push("no securityContext.runAsUser or runAsNonRoot was found, so the image config default applies");
  }
  return intent;
}
