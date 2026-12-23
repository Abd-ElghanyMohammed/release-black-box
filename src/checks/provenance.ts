import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as cryptoSign, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import type { CheckResult } from "./model.js";

/**
 * Offline provenance verification for a DSSE-wrapped in-toto statement.
 *
 * What this proves: the statement is signed by the key supplied, and its subject digest
 * is the artifact this record describes. What it does NOT prove: who built it, that the
 * key belongs to a CI system, or that the artifact is safe. Sigstore/Rekor trust roots
 * are out of scope; that needs a trusted root fetched from outside this tool.
 */

export interface DsseEnvelope {
  payloadType: string;
  payload: string;
  signatures: { keyid?: string; sig: string }[];
}

export interface InTotoStatement {
  _type?: string;
  subject?: { name?: string; digest?: Record<string, string> }[];
  predicateType?: string;
  predicate?: {
    buildDefinition?: { buildType?: string; externalParameters?: Record<string, unknown> };
    runDetails?: { builder?: { id?: string }; metadata?: { invocationId?: string; startedOn?: string; finishedOn?: string } };
    builder?: { id?: string };
  };
}

export function pae(payloadType: string, payload: Buffer): Buffer {
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${Buffer.byteLength(payloadType)} ${payloadType} ${payload.length} `, "utf8"),
    payload,
  ]);
}

export function keyFingerprint(key: KeyObject): string {
  const der = key.export({ type: "spki", format: "der" });
  return createHash("sha256").update(der).digest("hex");
}

export function loadPublicKey(path: string): KeyObject {
  return createPublicKey(readFileSync(path));
}

export interface ProvenanceRun {
  check: CheckResult;
  subjectMatches: boolean;
  signatureValid: boolean;
  statement: InTotoStatement | null;
}

export function verifyProvenance(opts: {
  imageId: string;
  bundlePath: string | null;
  publicKeyPath: string | null;
}): ProvenanceRun {
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const base: CheckResult = {
    id: "provenance",
    name: "Build provenance for this exact artifact (offline DSSE/in-toto verification)",
    category: "provenance",
    status: "blocked",
    summary: "",
    tool: { name: "rbx-dsse-verify", version: "1", origin: "builtin" },
    startedAt,
    durationMs: 0,
    facts: {},
    evidence: [],
    inputs: opts.bundlePath ? [{ path: opts.bundlePath }] : [],
    outputs: [],
    notes: [
      "Provenance says where an artifact came from and what built it. It does not say the artifact is safe, correct or deployed.",
      "Signature verification here uses the key supplied by the operator. No Sigstore/Rekor trust root, no identity binding, no transparency log.",
    ],
  };

  if (!opts.bundlePath) {
    return {
      check: {
        ...base,
        status: "absent",
        summary: "no provenance bundle was supplied, so provenance was not verified. This is not a pass.",
        durationMs: Date.now() - t0,
        evidence: [{ kind: "absent", detail: "no --bundle path was given for this release" }],
      },
      subjectMatches: false,
      signatureValid: false,
      statement: null,
    };
  }
  if (!existsSync(opts.bundlePath)) {
    return {
      check: {
        ...base,
        status: "blocked",
        summary: `the provenance bundle ${opts.bundlePath} does not exist, so nothing was verified.`,
        durationMs: Date.now() - t0,
        evidence: [{ kind: "blocked", detail: `missing bundle: ${opts.bundlePath}` }],
      },
      subjectMatches: false,
      signatureValid: false,
      statement: null,
    };
  }
  if (!opts.publicKeyPath || !existsSync(opts.publicKeyPath)) {
    return {
      check: {
        ...base,
        status: "blocked",
        summary: "a bundle was supplied but no public key was available, so the signature could not be verified.",
        durationMs: Date.now() - t0,
        evidence: [{ kind: "blocked", detail: `missing public key: ${opts.publicKeyPath ?? "<none>"}` }],
      },
      subjectMatches: false,
      signatureValid: false,
      statement: null,
    };
  }

  let envelope: DsseEnvelope;
  try {
    envelope = JSON.parse(readFileSync(opts.bundlePath, "utf8")) as DsseEnvelope;
  } catch {
    return {
      check: {
        ...base,
        status: "error",
        summary: "the bundle is not valid JSON, so nothing was verified.",
        durationMs: Date.now() - t0,
        evidence: [{ kind: "error", detail: `unparseable bundle: ${opts.bundlePath}` }],
      },
      subjectMatches: false,
      signatureValid: false,
      statement: null,
    };
  }

  const payload = Buffer.from(envelope.payload ?? "", "base64");
  let statement: InTotoStatement | null = null;
  try {
    statement = JSON.parse(payload.toString("utf8")) as InTotoStatement;
  } catch {
    statement = null;
  }

  const key = loadPublicKey(opts.publicKeyPath);
  const signature = envelope.signatures?.[0];
  let signatureValid = false;
  if (signature && envelope.payloadType) {
    try {
      signatureValid = cryptoVerify(null, pae(envelope.payloadType, payload), key, Buffer.from(signature.sig, "base64"));
    } catch {
      signatureValid = false;
    }
  }

  const want = opts.imageId.replace(/^sha256:/, "");
  const subject = statement?.subject?.find((s) => s.digest?.sha256) ?? statement?.subject?.[0];
  const subjectDigest = subject?.digest?.sha256 ?? null;
  const subjectMatches = subjectDigest === want;
  const builderId = statement?.predicate?.runDetails?.builder?.id ?? statement?.predicate?.builder?.id ?? null;
  const buildType = statement?.predicate?.buildDefinition?.buildType ?? null;
  const fingerprint = keyFingerprint(key);
  const passed = signatureValid && subjectMatches && statement !== null;

  const check: CheckResult = {
    ...base,
    status: passed ? "pass" : "fail",
    summary: passed
      ? `signature valid for key ${fingerprint.slice(0, 16)}... and the statement's subject digest is this artifact (${want.slice(0, 12)}).`
      : [
          statement === null ? "the payload is not a parseable in-toto statement" : null,
          signatureValid ? null : "the signature did not verify against the supplied key",
          subjectMatches ? null : `the statement subject ${subjectDigest ? subjectDigest.slice(0, 12) : "<none>"} is not this artifact ${want.slice(0, 12)}`,
        ]
          .filter(Boolean)
          .join("; "),
    durationMs: Date.now() - t0,
    facts: {
      payloadType: envelope.payloadType,
      keyId: signature?.keyid ?? null,
      keyFingerprint: fingerprint,
      statementType: statement?._type ?? null,
      predicateType: statement?.predicateType ?? null,
      subjectName: subject?.name ?? null,
      subjectDigest,
      imageDigest: `sha256:${want}`,
      subjectMatches,
      signatureValid,
      builderId,
      buildType,
      materials: null,
    },
    evidence: [
      { kind: "bundle", detail: `${opts.bundlePath} (payload ${payload.length} bytes)` },
      { kind: "signature", detail: `DSSE PAE signature over ${envelope.payloadType} with key ${fingerprint.slice(0, 16)}...: ${signatureValid ? "valid" : "invalid"}` },
      { kind: "subject", detail: `statement subject sha256 ${subjectDigest ?? "<none>"} vs artifact ${want}` },
      ...(builderId ? [{ kind: "builder", detail: `builder.id ${builderId}${buildType ? ` (buildType ${buildType})` : ""}` }] : []),
    ],
    outputs: [],
    notes: base.notes,
  };
  return { check, subjectMatches, signatureValid, statement };
}

export interface SignedBundle {
  envelope: DsseEnvelope;
  publicKeyPem: string;
  privateKeyPem: string;
}

/** Create a DSSE envelope for a synthetic statement. Used by the demo and tests. */
export function signStatement(opts: {
  statement: InTotoStatement;
  privateKeyPem: string;
  keyid?: string;
}): DsseEnvelope {
  const payload = Buffer.from(JSON.stringify(opts.statement), "utf8");
  const payloadType = "application/vnd.in-toto+json";
  const key = createPrivateKey(opts.privateKeyPem);
  const sig = cryptoSign(null, pae(payloadType, payload), key).toString("base64");
  return { payloadType, payload: payload.toString("base64"), signatures: [{ keyid: opts.keyid ?? "rbx-test-key", sig }] };
}

export function generateTestKeyPair(keyid = "rbx-test-key"): { publicKeyPem: string; privateKeyPem: string; keyid: string } {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
    privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    keyid,
  };
}

/** Build a synthetic SLSA-style statement for a release, clearly marked as test material. */
export function syntheticStatement(opts: {
  imageId: string;
  service: string;
  revision: string;
  builderId?: string;
}): InTotoStatement {
  return {
    _type: "https://in-toto.io/Statement/v1",
    subject: [{ name: opts.service, digest: { sha256: opts.imageId.replace(/^sha256:/, "") } }],
    predicateType: "https://slsa.dev/provenance/v1",
    predicate: {
      buildDefinition: {
        buildType: "https://rbx.local/synthetic-build/v1",
        externalParameters: { service: opts.service, revision: opts.revision },
      },
      runDetails: {
        builder: { id: opts.builderId ?? "https://rbx.local/synthetic-builder" },
        metadata: { invocationId: `synthetic-${opts.revision}` },
      },
    },
  };
}

export function writeBundle(path: string, envelope: DsseEnvelope): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(envelope, null, 2) + "\n", "utf8");
}
