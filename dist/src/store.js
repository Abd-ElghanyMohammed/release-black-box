import { mkdirSync, readFileSync, readdirSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
export class RecordStore {
    dir;
    constructor(dir) {
        this.dir = dir;
        mkdirSync(dir, { recursive: true });
    }
    file(imageId) {
        return join(this.dir, `${imageId.replace(/^sha256:/, "")}.json`);
    }
    save(record) {
        writeFileSync(this.file(record.imageId), JSON.stringify(record, null, 2) + "\n", "utf8");
    }
    get(imageId) {
        const path = this.file(imageId);
        if (!existsSync(path))
            return undefined;
        return JSON.parse(readFileSync(path, "utf8"));
    }
    all() {
        const out = new Map();
        if (!existsSync(this.dir))
            return out;
        for (const name of readdirSync(this.dir).filter((n) => n.endsWith(".json")).sort()) {
            const record = JSON.parse(readFileSync(join(this.dir, name), "utf8"));
            out.set(record.imageId, record);
        }
        return out;
    }
}
export function loadDeployments(path) {
    if (!existsSync(path))
        return [];
    const parsed = JSON.parse(readFileSync(path, "utf8"));
    return Array.isArray(parsed) ? parsed : parsed.deployments ?? [];
}
export function appendDeployment(path, deployment) {
    const all = loadDeployments(path);
    all.push(deployment);
    writeFileSync(path, JSON.stringify(all, null, 2) + "\n", "utf8");
    return all;
}
