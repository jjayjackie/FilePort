import { randomBytes, timingSafeEqual } from "node:crypto";
import { join } from "node:path";
import type { DesktopProof } from "../../shared/schemas";
import { hmacSha256Hex, KeyedMutex, randomCap, readPrivateJson, writePrivateJsonAtomic } from "../storage";

export interface PairedDeviceRecord {
  deviceId: string;
  deviceLabel: string;
  deviceSecret: string;
  pairedAt: string;
}

interface PairingStoreFile {
  version: 1;
  devices: PairedDeviceRecord[];
}

interface PendingChallenge {
  challengeId: string;
  challengeCode: string;
  deviceId: string;
  deviceLabel: string;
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
 * Manages interactive local desktop pairing and per-request HMAC-SHA256 proof verification
 * with replay protection and attempt rate limiting.
 */
export class DesktopPairingService {
  private readonly filePath: string;
  private readonly mutex = new KeyedMutex();
  private readonly devices = new Map<string, PairedDeviceRecord>();
  private readonly challenges = new Map<string, PendingChallenge>();
  private readonly recentBegins: number[] = [];
  private readonly usedNonces = new Map<string, number>();
  private loaded = false;

  constructor(dataDir: string) {
    this.filePath = join(dataDir, "desktop-pairing.json");
  }

  private async ensureLoaded(): Promise<void> {
    if (this.loaded) return;
    const raw = await readPrivateJson<PairingStoreFile>(this.filePath).catch(() => null);
    if (raw && raw.version === 1 && Array.isArray(raw.devices)) {
      for (const dev of raw.devices) {
        if (dev && typeof dev.deviceId === "string" && typeof dev.deviceSecret === "string") {
          this.devices.set(dev.deviceId, dev);
        }
      }
    }
    this.loaded = true;
  }

  private async persist(): Promise<void> {
    const payload: PairingStoreFile = {
      version: 1,
      devices: [...this.devices.values()],
    };
    await writePrivateJsonAtomic(this.filePath, payload);
  }

  async getStatus(deviceId: string): Promise<{ paired: boolean; pairedAt: string | null; deviceCount: number }> {
    await this.ensureLoaded();
    const rec = this.devices.get(deviceId);
    return {
      paired: Boolean(rec),
      pairedAt: rec?.pairedAt ?? null,
      deviceCount: this.devices.size,
    };
  }

  async begin(deviceId: string, deviceLabel: string): Promise<{
    challengeId: string;
    challengeCode: string;
    expiresAt: string;
    note: string;
  }> {
    await this.ensureLoaded();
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
      expiresAtMs,
      failedAttempts: 0,
    });

    return {
      challengeId,
      challengeCode,
      expiresAt: new Date(expiresAtMs).toISOString(),
      note: "Confirm this one-time pairing code on the local desktop host to authorize Finder/Explorer and terminal actions.",
    };
  }

  async finish(input: {
    challengeId: string;
    challengeCode: string;
    deviceId: string;
    deviceLabel: string;
    deviceSecret: string;
  }): Promise<{ paired: boolean; pairedAt: string }> {
    await this.ensureLoaded();
    return this.mutex.run("pairing", async () => {
      const now = Date.now();
      this.pruneChallenges(now);
      const challenge = this.challenges.get(input.challengeId);
      if (!challenge || challenge.deviceId !== input.deviceId) {
        throw new Error("Pairing challenge is invalid or expired");
      }
      if (challenge.failedAttempts >= MAX_CHALLENGE_FAILURES) {
        this.challenges.delete(input.challengeId);
        throw new Error("Pairing challenge locked after too many failed attempts");
      }
      const normalizedCode = input.challengeCode.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
      if (!safeEqualStrings(normalizedCode, challenge.challengeCode)) {
        challenge.failedAttempts += 1;
        if (challenge.failedAttempts >= MAX_CHALLENGE_FAILURES) {
          this.challenges.delete(input.challengeId);
        }
        throw new Error("Invalid pairing challenge code");
      }

      this.challenges.delete(input.challengeId);
      const pairedAt = new Date().toISOString();
      this.devices.set(input.deviceId, {
        deviceId: input.deviceId,
        deviceLabel: input.deviceLabel,
        deviceSecret: input.deviceSecret,
        pairedAt,
      });
      await this.persist();
      return { paired: true, pairedAt };
    });
  }

  async revoke(deviceId: string): Promise<{ revoked: boolean }> {
    await this.ensureLoaded();
    return this.mutex.run("pairing", async () => {
      const existed = this.devices.delete(deviceId);
      if (existed) await this.persist();
      return { revoked: existed };
    });
  }

  async verifyProof(proof: DesktopProof, scope: string): Promise<PairedDeviceRecord> {
    await this.ensureLoaded();
    const record = this.devices.get(proof.deviceId);
    if (!record) {
      throw new Error("This device is not paired with the desktop host; pair in FilePort Connections first");
    }
    const now = Date.now();
    if (Math.abs(now - proof.timestamp) > PROOF_WINDOW_MS) {
      throw new Error("Desktop action proof timestamp expired; check clock skew and retry");
    }
    this.pruneNonces(now);
    const nonceKey = `${proof.deviceId}:${proof.nonce}`;
    if (this.usedNonces.has(nonceKey)) {
      throw new Error("Desktop action proof nonce was already consumed (replay rejected)");
    }
    const payload = `${scope}:${proof.deviceId}:${proof.timestamp}:${proof.nonce}`;
    const expectedSig = hmacSha256Hex(record.deviceSecret, payload);
    if (!safeEqualStrings(proof.signature, expectedSig)) {
      throw new Error("Invalid desktop action proof signature");
    }
    this.usedNonces.set(nonceKey, now + NONCE_TTL_MS);
    return record;
  }

  private pruneChallenges(now: number): void {
    for (const [id, item] of this.challenges) {
      if (item.expiresAtMs <= now) this.challenges.delete(id);
    }
  }

  private pruneNonces(now: number): void {
    for (const [key, exp] of this.usedNonces) {
      if (exp <= now) this.usedNonces.delete(key);
    }
  }
}
