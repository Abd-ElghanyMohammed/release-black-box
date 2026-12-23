import { mkdirSync, readFileSync, readdirSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import type { ReleaseRecord } from "./model.js";
import type { Deployment } from "./analyze.js";

export class RecordStore {
  constructor(private dir: string) {
    mkdirSync(dir, { recursive: true });
  }

  private file(imageId: string): string {
    return join(this.dir, `${imageId.replace(/^sha256:/, "")}.json`);
  }

  save(record: ReleaseRecord): void {
    writeFileSync(this.file(record.imageId), JSON.stringify(record, null, 2) + "\n", "utf8");
  }

  get(imageId: string): ReleaseRecord | undefined {
    const path = this.file(imageId);
    if (!existsSync(path)) return undefined;
    return JSON.parse(readFileSync(path, "utf8")) as ReleaseRecord;
  }

  all(): Map<string, ReleaseRecord> {
    const out = new Map<string, ReleaseRecord>();
    if (!existsSync(this.dir)) return out;
    for (const name of readdirSync(this.dir).filter((n) => n.endsWith(".json")).sort()) {
      const record = JSON.parse(readFileSync(join(this.dir, name), "utf8")) as ReleaseRecord;
      out.set(record.imageId, record);
    }
    return out;
  }
}

export function loadDeployments(path: string): Deployment[] {
  if (!existsSync(path)) return [];
  const parsed = JSON.parse(readFileSync(path, "utf8")) as Deployment[] | { deployments: Deployment[] };
  return Array.isArray(parsed) ? parsed : parsed.deployments ?? [];
}

export function appendDeployment(path: string, deployment: Deployment): Deployment[] {
  const all = loadDeployments(path);
  all.push(deployment);
  writeFileSync(path, JSON.stringify(all, null, 2) + "\n", "utf8");
  return all;
}
