import { randomBytes, timingSafeEqual } from "node:crypto";
import { rm } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import type { DesktopProof } from "../../shared/schemas";
import {
  canonicalRequestHash,
  hmacSha256Hex,
  KeyedMutex,
  randomCap,
  readPrivateJson,
  writePrivateJsonAtomic,
  writePrivateTextAtomic,
} from "../storage";

const PairedDeviceSchema = z.strictObject({
  deviceId: z.string().min(8).max(128),
  deviceLabel: z.string().min(1).max(128),
  deviceSecret: z.string().regex(/^[0-9a-f]{64}$/),
  pairedAt: z.string().min(1).max(64),
});
export type PairedDeviceRecord = z.infer<typeof PairedDeviceSchema>;

const PairingStoreFileSchema = z.strictObject({
  version: z.literal(1),
  epoch: z.number().int().nonnegative(),
  devices: z.array(PairedDeviceSchema),
  recentNonces: z
    .array(
      z.strictObject({
        key: z.string().min(1).max(256),
        expiresAtMs: z.number().int().positive(),
      }),
    )
    .default([]),
});

interface PendingChallenge {
  challengeId: string;
  challengeCode: string;
  deviceId: string;
  deviceLabel: string;
  purpose: "pair" | "revoke";
  expiresAtMs: number;
  failedAttempts: number;
}

const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const CHALLENGE_TTL_MS = 5 * 60 * 1000;
const MAX_CHALLENGE_FAILURES = 5;
const MAX_CHALLENGES_PER_WINDOW = 10;
const PROOF_WINDOW_MS = 60_000;
const NONCE_TTL_MS = 120_000;

function generateChallengeCode(): string {
  const bytes = randomBytes(6);
  let out = "";
  for (let i = 0; i < 6; i += 1) {
    out += CODE_ALPHABET[bytes[i] % CODE_ALPHABET.length];
  }
  return out;
}

function safeEqualStrings(left: string, right: string): boolean {
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  if (a.byteLength !== b.byteLength) return false;
  return timingSafeEqual(a, b);
}

/**
 * Interactive local desktop pairing & restart-safe HMAC-SHA256 proof verifier:
 * - Refuses enrollment on headless hosts.
 * - NEVER returns the 6-character challenge code over RPC; writes it exclusively to an
 *   owner-only `0600` local file (`pairing-code.txt`) on the desktop host.
 * - Protects existing device keys from overwrite and requires proof or local challenge for revocation.
 * - Persists a monotonic `epoch` (bumped on startup and revocation) plus recent consumed nonces,
 *   and binds every proof to `(hostInstanceId, epoch, scope, canonicalRequestHash, deviceId, timestamp, nonce)`.
 */
export class DesktopPairingService {
  private readonly filePath: string;
  readonly challengeFilePath: string;
  private readonly mutex = new KeyedMutex();
  private readonly devices = new Map<string, PairedDeviceRecord>();
  private readonly challenges = new Map<string, PendingChallenge>();
  private readonly recentBegins: number[] = [];
  private readonly usedNonces = new Map<string, number>();
  private epoch = 1;
  private loadPromise: Promise<void> | null = null;

  constructor(
    dataDir: string,
    private readonly getHostInstanceId: () => Promise<string>,
    private readonly hasGuiSession: () => boolean,
  ) {
    this.filePath = join(dataDir, "desktop-pairing.json");
    this.challengeFilePath = join(dataDir, "pairing-code.txt");
  }

  async ensureLoaded(): Promise<void> {
    if (!this.loadPromise) {
      this.loadPromise = this.loadInternal();
    }
    return this.loadPromise;
  }

  private async loadInternal(): Promise<void> {
    const raw = await readPrivateJson<unknown>(this.filePath).catch(() => null);
    const parsed = PairingStoreFileSchema.safeParse(raw);
    const now = Date.now();
    if (parsed.success) {
      // Bump epoch across restarts so pre-restart proofs cannot be replayed.
      this.epoch = parsed.data.epoch + 1;
      for (const dev of parsed.data.devices) {
        this.devices.set(dev.deviceId, dev);
      }
      for (const nonce of parsed.data.recentNonces) {
        if (nonce.expiresAtMs > now) {
          this.usedNonces.set(nonce.key, nonce.expiresAtMs);
        }
      }
      await this.persist();
    }
    await rm(this.challengeFilePath, { force: true }).catch(() => {});
  }

  private async persist(): Promise<void> {
    const now = Date.now();
    this.pruneNonces(now);
    const payload = {
      version: 1 as const,
      epoch: this.epoch,
      devices: [...this.devices.values()],
      recentNonces: [...this.usedNonces.entries()].slice(-500).map(([key, expiresAtMs]) => ({ key, expiresAtMs })),
    };
    await writePrivateJsonAtomic(this.filePath, payload);
  }

  async getStatus(deviceId: string): Promise<{
    hostInstanceId: string;
    epoch: number;
    paired: boolean;
    pairedAt: string | null;
    deviceCount: number;
  }> {
    await this.ensureLoaded();
    const hostInstanceId = await this.getHostInstanceId();
    const rec = this.devices.get(deviceId);
    return {
      hostInstanceId,
      epoch: this.epoch,
      paired: Boolean(rec),
      pairedAt: rec?.pairedAt ?? null,
      deviceCount: this.devices.size,
    };
  }

  async begin(
    deviceId: string,
    deviceLabel: string,
    purpose: "pair" | "revoke" = "pair",
  ): Promise<{
    challengeId: string;
    challengeFilePath: string;
    expiresAt: string;
    note: string;
  }> {
    await this.ensureLoaded();
    if (!this.hasGuiSession()) {
      throw new Error("Desktop pairing is disabled on headless hosts without an interactive GUI session");
    }
    const now = Date.now();
    this.pruneChallenges(now);
    const windowStart = now - CHALLENGE_TTL_MS;
    while (this.recentBegins.length > 0 && this.recentBegins[0] < windowStart) {
      this.recentBegins.shift();
    }
    if (this.recentBegins.length >= MAX_CHALLENGES_PER_WINDOW) {
      throw new Error("Too many desktop pairing attempts; wait a few minutes and retry");
    }
    this.recentBegins.push(now);

    const challengeId = randomCap();
    const challengeCode = generateChallengeCode();
    const expiresAtMs = now + CHALLENGE_TTL_MS;
    this.challenges.set(challengeId, {
      challengeId,
      challengeCode,
      deviceId,
      deviceLabel,
      purpose,
      expiresAtMs,
      failedAttempts: 0,
    });

    // Write the one-time challenge code ONLY to the local owner-only file on L — NEVER return it over RPC!
    const fileBody = [
      `FilePort Local Desktop Verification (${purpose.toUpperCase()})`,
      `Code: ${challengeCode}`,
      `Device: ${deviceLabel} (${deviceId})`,
      `Expires: ${new Date(expiresAtMs).toISOString()}`,
      "",
    ].join("\n");
    await writePrivateTextAtomic(this.challengeFilePath, fileBody);

    return {
      challengeId,
      challengeFilePath: this.challengeFilePath,
      expiresAt: new Date(expiresAtMs).toISOString(),
      note: `Read the 6-character code from ${this.challengeFilePath} on this desktop machine and enter it to confirm.`,
    };
  }

  async finish(input: {
    challengeId: string;
    challengeCode: string;
    deviceId: string;
    deviceLabel: string;
    deviceSecret: string;
    replaceExisting: boolean;
  }): Promise<{ hostInstanceId: string; epoch: number; paired: boolean; pairedAt: string }> {
    await this.ensureLoaded();
    if (!this.hasGuiSession()) {
      throw new Error("Desktop pairing is disabled on headless hosts");
    }
    const hostInstanceId = await this.getHostInstanceId();
    return this.mutex.run("pairing", async () => {
      const now = Date.now();
      this.pruneChallenges(now);
      const challenge = this.challenges.get(input.challengeId);
      if (!challenge || challenge.deviceId !== input.deviceId || challenge.purpose !== "pair") {
        throw new Error("Pairing challenge is invalid or expired");
      }
      if (this.devices.has(input.deviceId) && !input.replaceExisting) {
        throw new Error("This device is already paired; set replaceExisting to rotate its pairing key");
      }
      if (challenge.failedAttempts >= MAX_CHALLENGE_FAILURES) {
        this.challenges.delete(input.challengeId);
        await rm(this.challengeFilePath, { force: true }).catch(() => {});
        throw new Error("Pairing challenge locked after too many failed attempts");
      }
      const normalizedCode = input.challengeCode.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
      if (!safeEqualStrings(normalizedCode, challenge.challengeCode)) {
        challenge.failedAttempts += 1;
        if (challenge.failedAttempts >= MAX_CHALLENGE_FAILURES) {
          this.challenges.delete(input.challengeId);
          await rm(this.challengeFilePath, { force: true }).catch(() => {});
        }
        throw new Error("Invalid pairing challenge code");
      }

      this.challenges.delete(input.challengeId);
      await rm(this.challengeFilePath, { force: true }).catch(() => {});
      const pairedAt = new Date().toISOString();
      this.devices.set(input.deviceId, {
        deviceId: input.deviceId,
        deviceLabel: input.deviceLabel,
        deviceSecret: input.deviceSecret,
        pairedAt,
      });
      await this.persist();
      return { hostInstanceId, epoch: this.epoch, paired: true, pairedAt };
    });
  }

  async revoke(input: {
    deviceId: string;
    proof?: DesktopProof;
    challengeId?: string;
    challengeCode?: string;
  }): Promise<{ revoked: boolean; epoch: number }> {
    await this.ensureLoaded();
    return this.mutex.run("pairing", async () => {
      let authorized = false;
      if (input.proof) {
        if (input.proof.deviceId !== input.deviceId) {
          throw new Error("Revocation proof device ID does not match target device");
        }
        await this.verifyProofInternal(input.proof, "desktop.pair.revoke", { deviceId: input.deviceId });
        authorized = true;
      } else if (input.challengeId && input.challengeCode) {
        const now = Date.now();
        this.pruneChallenges(now);
        const challenge = this.challenges.get(input.challengeId);
        if (!challenge || challenge.deviceId !== input.deviceId || challenge.purpose !== "revoke") {
          throw new Error("Revocation challenge is invalid or expired");
        }
        const normalized = input.challengeCode.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
        if (!safeEqualStrings(normalized, challenge.challengeCode)) {
          challenge.failedAttempts += 1;
          if (challenge.failedAttempts >= MAX_CHALLENGE_FAILURES) {
            this.challenges.delete(input.challengeId);
            await rm(this.challengeFilePath, { force: true }).catch(() => {});
          }
          throw new Error("Invalid revocation challenge code");
        }
        this.challenges.delete(input.challengeId);
        await rm(this.challengeFilePath, { force: true }).catch(() => {});
        authorized = true;
      }

      if (!authorized) {
        throw new Error("Revoking a paired desktop device requires a valid proof or local recovery challenge");
      }

      const existed = this.devices.delete(input.deviceId);
      if (existed) {
        this.epoch += 1;
        await this.persist();
      }
      return { revoked: existed, epoch: this.epoch };
    });
  }

  async verifyProof(proof: DesktopProof, scope: string, requestPayload: unknown): Promise<PairedDeviceRecord> {
    await this.ensureLoaded();
    return this.mutex.run("proof-verify", () => this.verifyProofInternal(proof, scope, requestPayload));
  }

  private async verifyProofInternal(
    proof: DesktopProof,
    scope: string,
    requestPayload: unknown,
  ): Promise<PairedDeviceRecord> {
    const hostInstanceId = await this.getHostInstanceId();
    const record = this.devices.get(proof.deviceId);
    if (!record) {
      throw new Error("This device is not paired with the desktop host; pair in FilePort Connections first");
    }
    if (proof.hostInstanceId !== hostInstanceId) {
      throw new Error("Desktop action proof targets a different host instance");
    }
    if (proof.epoch !== this.epoch) {
      throw new Error("Desktop action proof epoch is stale; refresh pairing status");
    }
    const now = Date.now();
    if (Math.abs(now - proof.timestamp) > PROOF_WINDOW_MS) {
      throw new Error("Desktop action proof timestamp expired; check clock skew and retry");
    }
    const expectedRequestHash = canonicalRequestHash(scope, requestPayload);
    if (!safeEqualStrings(proof.requestHash, expectedRequestHash)) {
      throw new Error("Desktop action proof does not match the request arguments");
    }
    this.pruneNonces(now);
    const nonceKey = `${proof.deviceId}:${proof.nonce}`;
    if (this.usedNonces.has(nonceKey)) {
      throw new Error("Desktop action proof nonce was already consumed (replay rejected)");
    }
    const signingInput = `${hostInstanceId}:${proof.epoch}:${scope}:${proof.requestHash}:${proof.deviceId}:${proof.timestamp}:${proof.nonce}`;
    const expectedSig = hmacSha256Hex(record.deviceSecret, signingInput);
    if (!safeEqualStrings(proof.signature, expectedSig)) {
      throw new Error("Invalid desktop action proof signature");
    }
    this.usedNonces.set(nonceKey, now + NONCE_TTL_MS);
    await this.persist();
    return record;
  }

  private pruneChallenges(now: number): void {
    let removedAny = false;
    for (const [id, item] of this.challenges) {
      if (item.expiresAtMs <= now) {
        this.challenges.delete(id);
        removedAny = true;
      }
    }
    if (removedAny && this.challenges.size === 0) {
      void rm(this.challengeFilePath, { force: true }).catch(() => {});
    }
  }

  private pruneNonces(now: number): void {
    for (const [key, exp] of this.usedNonces) {
      if (exp <= now) this.usedNonces.delete(key);
    }
  }
}
