/**
 * Minimal, dependency-free tar (ustar) reader/writer.
 * Only what the release inspector needs: regular files, directories, symlinks,
 * pax path overrides and GNU long names. Nothing is extracted to disk.
 */
const BLOCK = 512;
function readStr(buf, off, len) {
    const slice = buf.subarray(off, off + len);
    const end = slice.indexOf(0);
    return (end === -1 ? slice : slice.subarray(0, end)).toString("utf8");
}
function readOct(buf, off, len) {
    const s = readStr(buf, off, len).trim();
    if (!s)
        return 0;
    return parseInt(s, 8);
}
export function parseTar(buf) {
    const entries = [];
    let off = 0;
    let pendingPath;
    while (off + BLOCK <= buf.length) {
        const header = buf.subarray(off, off + BLOCK);
        if (header.every((b) => b === 0))
            break; // end of archive
        const name = readStr(header, 0, 100);
        const mode = readOct(header, 100, 8);
        const size = readOct(header, 124, 12);
        const typeflag = String.fromCharCode(header[156] || 48);
        const linkname = readStr(header, 157, 100);
        const magic = readStr(header, 257, 6);
        const prefix = magic.startsWith("ustar") ? readStr(header, 345, 155) : "";
        const dataStart = off + BLOCK;
        if (dataStart + size > buf.length) {
            throw new Error(`truncated tar entry: ${name}`);
        }
        const data = buf.subarray(dataStart, dataStart + size);
        off = dataStart + Math.ceil(size / BLOCK) * BLOCK;
        if (typeflag === "x") {
            // pax extended header: honor a path= record
            for (const rec of data.toString("utf8").split("\n")) {
                const m = /^\d+ path=(.*)$/.exec(rec);
                if (m)
                    pendingPath = m[1];
            }
            continue;
        }
        if (typeflag === "L") {
            pendingPath = data.toString("utf8").replace(/\0+$/, "");
            continue;
        }
        if (typeflag === "g")
            continue;
        const full = pendingPath ?? (prefix ? `${prefix}/${name}` : name);
        pendingPath = undefined;
        const kind = typeflag === "5" ? "dir" : typeflag === "2" ? "symlink" : typeflag === "0" || typeflag === "\0" ? "file" : "other";
        entries.push({
            name: full,
            type: kind,
            mode,
            size,
            linkname: linkname || undefined,
            content: kind === "file" ? Buffer.from(data) : undefined,
        });
    }
    return entries;
}
function writeStr(buf, off, len, value) {
    const b = Buffer.from(value, "utf8");
    b.copy(buf, off, 0, Math.min(b.length, len));
}
function writeOct(buf, off, len, value) {
    const s = value.toString(8).padStart(len - 1, "0");
    buf.write(s, off, "ascii");
    buf[off + len - 1] = 0;
}
export function buildTar(entries) {
    const chunks = [];
    for (const e of entries) {
        const content = e.type === "file" ? (e.content ?? Buffer.alloc(0)) : Buffer.alloc(0);
        const header = Buffer.alloc(BLOCK);
        let name = e.name.replace(/^\/+/, "");
        let prefix = "";
        if (Buffer.byteLength(name) > 100) {
            const cut = name.lastIndexOf("/", 155);
            if (cut <= 0)
                throw new Error(`path too long for ustar: ${name}`);
            prefix = name.slice(0, cut);
            name = name.slice(cut + 1);
            if (Buffer.byteLength(prefix) > 155 || Buffer.byteLength(name) > 100) {
                throw new Error(`path too long for ustar: ${e.name}`);
            }
        }
        writeStr(header, 0, 100, name);
        writeOct(header, 100, 8, e.mode || (e.type === "dir" ? 0o755 : 0o644));
        writeOct(header, 108, 8, 0);
        writeOct(header, 116, 8, 0);
        writeOct(header, 124, 12, content.length);
        writeOct(header, 136, 12, 1700000000);
        header.write("        ", 148, "ascii"); // checksum placeholder
        const typeflag = e.type === "dir" ? "5" : e.type === "symlink" ? "2" : "0";
        header.write(typeflag, 156, "ascii");
        writeStr(header, 157, 100, e.linkname ?? "");
        writeStr(header, 257, 6, "ustar");
        writeStr(header, 263, 2, "00");
        writeStr(header, 265, 32, "root");
        writeStr(header, 297, 32, "root");
        writeStr(header, 345, 155, prefix);
        let sum = 0;
        for (const b of header)
            sum += b;
        const chk = sum.toString(8).padStart(6, "0") + "\0 ";
        header.write(chk, 148, "ascii");
        chunks.push(header);
        if (content.length) {
            chunks.push(content);
            const pad = (BLOCK - (content.length % BLOCK)) % BLOCK;
            if (pad)
                chunks.push(Buffer.alloc(pad));
        }
    }
    chunks.push(Buffer.alloc(BLOCK * 2));
    return Buffer.concat(chunks);
}
