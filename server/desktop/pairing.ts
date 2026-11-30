import { randomBytes, timingSafeEqual } from "node:crypto";
import { readdir, rm } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import type { DesktopProof } from "../../shared/schemas";
import {
  canonicalRequestHash,
  ensurePrivateDir,
  hmacSha256Hex,
  KeyedMutex,
  randomCap,
  readPrivateJson,
  safeTruncate,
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

const PairingStoreV2Schema = z.strictObject({
  version: z.literal(2),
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

const PairingStoreLegacyV1Schema = z.object({
  version: z.literal(1),
  epoch: z.number().int().nonnegative().default(1),
  devices: z.array(z.unknown()).default([]),
});

interface PendingChallenge {
  challengeId: string;
  challengeCode: string;
  challengeFilePath: string;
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
const STORE_MUTEX_KEY = "pairing-store";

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
 * Interactive local desktop pairing & restart-safe HMAC-SHA256 proof verifier (store v2):
 * - Fails closed on non-ENOENT read errors or corrupted store files (never overwrites intact pairings!).
 * - Commits in-memory `devices` / `epoch` / `usedNonces` mutations ONLY AFTER `writePrivateJsonAtomic` succeeds.
 * - Fails closed when strict owner-only directory/file permissions cannot be established and verified.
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
  private legacyRePairRequired = false;
  private loadPromise: Promise<void> | null = null;

  constructor(
    private readonly dataDir: string,
    private readonly getHostInstanceId: () => Promise<string>,
    private readonly hasGuiSession: () => boolean,
  ) {
    this.filePath = join(dataDir, "desktop-pairing.json");
    this.challengeFilePath = join(dataDir, "pairing-code.txt");
  }

  async ensureLoaded(): Promise<void> {
    if (!this.loadPromise) {
      this.loadPromise = this.loadInternal().catch((err) => {
        this.loadPromise = null;
        throw err;
      });
    }
    return this.loadPromise;
  }

  private async loadInternal(): Promise<void> {
    await ensurePrivateDir(this.dataDir);
    // Propagate I/O or JSON syntax errors (readPrivateJson returns null ONLY on ENOENT).
    const raw = await readPrivateJson<unknown>(this.filePath);
    const now = Date.now();
    if (raw !== null) {
      const parsedV2 = PairingStoreV2Schema.safeParse(raw);
      if (parsedV2.success) {
        const nextEpoch = parsedV2.data.epoch + 1;
        const nextDevices = new Map<string, PairedDeviceRecord>();
        for (const dev of parsedV2.data.devices) {
          nextDevices.set(dev.deviceId, dev);
        }
        const nextNonces = new Map<string, number>();
        for (const nonce of parsedV2.data.recentNonces) {
          if (nonce.expiresAtMs > now) {
            nextNonces.set(nonce.key, nonce.expiresAtMs);
          }
        }
        await this.persistState(nextEpoch, nextDevices, nextNonces);
        this.epoch = nextEpoch;
        this.devices.clear();
        for (const [k, v] of nextDevices) this.devices.set(k, v);
        this.usedNonces.clear();
        for (const [k, v] of nextNonces) this.usedNonces.set(k, v);
      } else {
        const parsedV1 = PairingStoreLegacyV1Schema.safeParse(raw);
        if (parsedV1.success) {
          const nextEpoch = parsedV1.data.epoch + 1;
          const emptyDevices = new Map<string, PairedDeviceRecord>();
          const emptyNonces = new Map<string, number>();
          await this.persistState(nextEpoch, emptyDevices, emptyNonces);
          this.epoch = nextEpoch;
          this.devices.clear();
          this.usedNonces.clear();
          this.legacyRePairRequired = parsedV1.data.devices.length > 0;
        } else {
          throw new Error("Persisted desktop-pairing.json is corrupted; refusing to overwrite");
        }
      }
    }

    // Sweep stale challenge code files from prior runs.
    const names = await readdir(this.dataDir).catch(() => [] as string[]);
    for (const name of names) {
      if (name === "pairing-code.txt" || /^pairing-code-[0-9a-f]+\.txt$/.test(name)) {
        await rm(join(this.dataDir, name), { force: true }).catch(() => {});
      }
    }
  }

  private async persistState(
    nextEpoch: number,
    nextDevices: Map<string, PairedDeviceRecord>,
    nextNonces: Map<string, number>,
  ): Promise<void> {
    const now = Date.now();
    const activeNonces: Array<{ key: string; expiresAtMs: number }> = [];
    for (const [key, expiresAtMs] of nextNonces) {
      if (expiresAtMs > now) {
        activeNonces.push({ key, expiresAtMs });
      }
    }
    const payload = {
      version: 2 as const,
      epoch: nextEpoch,
      devices: [...nextDevices.values()],
      recentNonces: activeNonces.slice(-500),
    };
    await writePrivateJsonAtomic(this.filePath, payload);
  }

  async getStatus(deviceId: string): Promise<{
    hostInstanceId: string;
    epoch: number;
    paired: boolean;
    pairedAt: string | null;
    deviceCount: number;
    legacyRePairRequired: boolean;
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
      legacyRePairRequired: !rec && this.legacyRePairRequired,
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
    return this.mutex.run(STORE_MUTEX_KEY, async () => {
      const now = Date.now();
      await this.pruneChallenges(now);
      const windowStart = now - CHALLENGE_TTL_MS;
      while (this.recentBegins.length > 0 && this.recentBegins[0] < windowStart) {
        this.recentBegins.shift();
      }
      if (this.recentBegins.length >= MAX_CHALLENGES_PER_WINDOW) {
        throw new Error("Too many desktop pairing attempts; wait a few minutes and retry");
      }

      const challengeId = randomCap();
      const challengeCode = generateChallengeCode();
      const challengeFilePath = join(this.dataDir, `pairing-code-${challengeId.slice(0, 12)}.txt`);
      const expiresAtMs = now + CHALLENGE_TTL_MS;

      // Write & verify strict owner-only permissions BEFORE registering the challenge (fails closed!).
      const fileBody = [
        `FilePort Local Desktop Verification (${purpose.toUpperCase()})`,
        `Code: ${challengeCode}`,
        `Device: ${deviceLabel} (${deviceId})`,
        `Expires: ${new Date(expiresAtMs).toISOString()}`,
        "",
      ].join("\n");
      await writePrivateTextAtomic(challengeFilePath, fileBody);

      this.recentBegins.push(now);
      this.challenges.set(challengeId, {
        challengeId,
        challengeCode,
        challengeFilePath,
        deviceId,
        deviceLabel,
        purpose,
        expiresAtMs,
        failedAttempts: 0,
      });

      return {
        challengeId,
        challengeFilePath,
        expiresAt: new Date(expiresAtMs).toISOString(),
        note: safeTruncate(
          `Read the 6-character code from ${challengeFilePath} on this desktop machine and enter it to confirm.`,
          320,
        ),
      };
    });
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
    return this.mutex.run(STORE_MUTEX_KEY, async () => {
      const now = Date.now();
      await this.pruneChallenges(now);
      const challenge = this.challenges.get(input.challengeId);
      if (!challenge || challenge.deviceId !== input.deviceId || challenge.purpose !== "pair") {
        throw new Error("Pairing challenge is invalid or expired");
      }
      if (this.devices.has(input.deviceId) && !input.replaceExisting) {
        throw new Error("This device is already paired; set replaceExisting to rotate its pairing key");
      }
      if (challenge.failedAttempts >= MAX_CHALLENGE_FAILURES) {
        this.challenges.delete(input.challengeId);
        await rm(challenge.challengeFilePath, { force: true }).catch(() => {});
        throw new Error("Pairing challenge locked after too many failed attempts");
      }
      const normalizedCode = input.challengeCode.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
      if (!safeEqualStrings(normalizedCode, challenge.challengeCode)) {
        challenge.failedAttempts += 1;
        if (challenge.failedAttempts >= MAX_CHALLENGE_FAILURES) {
          this.challenges.delete(input.challengeId);
          await rm(challenge.challengeFilePath, { force: true }).catch(() => {});
        }
        throw new Error("Invalid pairing challenge code");
      }

      const pairedAt = new Date().toISOString();
      const nextDevices = new Map(this.devices);
      nextDevices.set(input.deviceId, {
        deviceId: input.deviceId,
        deviceLabel: input.deviceLabel,
        deviceSecret: input.deviceSecret,
        pairedAt,
      });

      // Persist atomically with owner-only permission verification BEFORE mutating in-memory `devices`!
      await this.persistState(this.epoch, nextDevices, this.usedNonces);

      this.challenges.delete(input.challengeId);
      await rm(challenge.challengeFilePath, { force: true }).catch(() => {});
      this.devices.set(input.deviceId, nextDevices.get(input.deviceId)!);
      this.legacyRePairRequired = false;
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
    return this.mutex.run(STORE_MUTEX_KEY, async () => {
      let authorized = false;
      let consumedChallenge: PendingChallenge | null = null;
      if (input.proof) {
        if (input.proof.deviceId !== input.deviceId) {
          throw new Error("Revocation proof device ID does not match target device");
        }
        await this.verifyProofInternal(input.proof, "desktop.pair.revoke", { deviceId: input.deviceId });
        authorized = true;
      } else if (input.challengeId && input.challengeCode) {
        const now = Date.now();
        await this.pruneChallenges(now);
        const challenge = this.challenges.get(input.challengeId);
        if (!challenge || challenge.deviceId !== input.deviceId || challenge.purpose !== "revoke") {
          throw new Error("Revocation challenge is invalid or expired");
        }
        const normalized = input.challengeCode.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
        if (!safeEqualStrings(normalized, challenge.challengeCode)) {
          challenge.failedAttempts += 1;
          if (challenge.failedAttempts >= MAX_CHALLENGE_FAILURES) {
            this.challenges.delete(input.challengeId);
            await rm(challenge.challengeFilePath, { force: true }).catch(() => {});
          }
          throw new Error("Invalid revocation challenge code");
        }
        consumedChallenge = challenge;
        authorized = true;
      }

      if (!authorized) {
        throw new Error("Revoking a paired desktop device requires a valid proof or local recovery challenge");
      }

      const existed = this.devices.has(input.deviceId);
      if (existed) {
        const nextDevices = new Map(this.devices);
        nextDevices.delete(input.deviceId);
        const nextEpoch = this.epoch + 1;
        await this.persistState(nextEpoch, nextDevices, this.usedNonces);
        this.devices.delete(input.deviceId);
        this.epoch = nextEpoch;
      }
      if (consumedChallenge) {
        this.challenges.delete(consumedChallenge.challengeId);
        await rm(consumedChallenge.challengeFilePath, { force: true }).catch(() => {});
      }
      return { revoked: existed, epoch: this.epoch };
    });
  }

  async verifyProof(proof: DesktopProof, scope: string, requestPayload: unknown): Promise<PairedDeviceRecord> {
    await this.ensureLoaded();
    return this.mutex.run(STORE_MUTEX_KEY, () => this.verifyProofInternal(proof, scope, requestPayload));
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
    const nextNonces = new Map(this.usedNonces);
    nextNonces.set(nonceKey, now + NONCE_TTL_MS);
    await this.persistState(this.epoch, this.devices, nextNonces);
    this.usedNonces.set(nonceKey, now + NONCE_TTL_MS);
    return record;
  }

  private async pruneChallenges(now: number): Promise<void> {
    for (const [id, item] of this.challenges) {
      if (item.expiresAtMs <= now) {
        this.challenges.delete(id);
        await rm(item.challengeFilePath, { force: true }).catch(() => {});
      }
    }
  }

  private pruneNonces(now: number): void {
    for (const [key, exp] of this.usedNonces) {
      if (exp <= now) this.usedNonces.delete(key);
    }
  }
}
