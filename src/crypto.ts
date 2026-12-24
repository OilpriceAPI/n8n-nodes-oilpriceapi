import { createHash, createPublicKey, sign, verify, type KeyObject } from 'node:crypto';

export const DEFAULT_JWKS_URL = 'https://api.oilpriceapi.com/.well-known/jwks.json';
export const DEFAULT_JWKS_TTL_MS = 60 * 60 * 1000; // 1 hour

export interface JwkEd25519 {
  kty: string;
  crv: string;
  x: string;
  kid?: string;
  alg?: string;
  use?: string;
}

export interface JwksDocument {
  keys: JwkEd25519[];
}

export interface SignatureReceipt {
  signature: string | null;
  timestamp: string | null;
  contentSha256: string | null;
  computedContentSha256: string | null;
  keyId: string | null;
  etag: string | null;
  billingStatus: string | null;
  requestId: string | null;
  present: boolean;
}

export interface VerifyReceiptInput {
  rawBody?: string | Buffer;
  contentSha256?: string;
  timestamp: string;
  signature: string;
  jwks: JwksDocument;
  keyId?: string;
}

export interface VerifyReceiptResult {
  valid: boolean;
  keyId: string | null;
  algorithm: 'Ed25519';
  contentSha256: string | null;
  timestamp: string;
  canonicalMessage: string | null;
  verifiedOffline: true;
  verifiedAt: string;
  reason?: string;
}

export interface SignedReceiptArtifacts {
  signature: string;
  timestamp: string;
  contentSha256: string;
  canonicalMessage: string;
}

export function sha256Hex(rawBody: string | Buffer): string {
  return createHash('sha256').update(rawBody).digest('hex');
}

export function buildCanonicalMessage(timestamp: string, contentSha256Hex: string): Buffer {
  return Buffer.from(`${timestamp}.${contentSha256Hex.toLowerCase()}`, 'utf8');
}

export function decodeBase64Url(input: string): Buffer {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  return Buffer.from(normalized + '='.repeat(padLen), 'base64');
}

export function encodeBase64Url(buf: Buffer): string {
  return buf
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
}

export function parseSignatureHeader(signatureHeader: string): {
  version: string;
  signatureBytes: Buffer;
} {
  const trimmed = signatureHeader.trim();
  const match = /^(v1)=([A-Za-z0-9_-]+=*)$/.exec(trimmed);
  if (!match) {
    throw new Error(
      'Invalid X-OilPriceAPI-Signature format: expected "v1=<base64url>".',
    );
  }
  const signatureBytes = decodeBase64Url(match[2]);
  if (signatureBytes.length !== 64) {
    throw new Error(
      `Invalid Ed25519 signature length: expected 64 bytes, got ${signatureBytes.length}.`,
    );
  }
  return { version: match[1], signatureBytes };
}

function getHeaderCaseInsensitive(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string | null {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower && v !== undefined) {
      if (Array.isArray(v)) {
        return v[0] ?? null;
      }
      return v;
    }
  }
  return null;
}

export function extractReceiptFromHeaders(
  headers: Record<string, string | string[] | undefined>,
  rawBody?: string | Buffer,
): SignatureReceipt {
  const signature = getHeaderCaseInsensitive(headers, 'x-oilpriceapi-signature');
  const timestamp = getHeaderCaseInsensitive(headers, 'x-oilpriceapi-signature-timestamp');
  const headerSha256 = getHeaderCaseInsensitive(headers, 'x-oilpriceapi-content-sha256');
  const keyId = getHeaderCaseInsensitive(headers, 'x-oilpriceapi-signature-key-id');
  const etag = getHeaderCaseInsensitive(headers, 'etag');
  const billingStatus = getHeaderCaseInsensitive(headers, 'x-oilpriceapi-billing-status');
  const requestId = getHeaderCaseInsensitive(headers, 'x-request-id');
  const computedContentSha256 = rawBody !== undefined ? sha256Hex(rawBody) : null;

  return {
    signature,
    timestamp,
    contentSha256: headerSha256 ?? computedContentSha256,
    computedContentSha256,
    keyId,
    etag,
    billingStatus,
    requestId,
    present: Boolean(signature && timestamp),
  };
}

export function signCanonicalReceipt(
  privateKey: KeyObject,
  rawBody: string | Buffer,
  timestamp: string,
): SignedReceiptArtifacts {
  const contentSha256 = sha256Hex(rawBody);
  const canonicalMessage = `${timestamp}.${contentSha256}`;
  const sigBytes = sign(null, Buffer.from(canonicalMessage, 'utf8'), privateKey);
  return {
    signature: `v1=${encodeBase64Url(sigBytes)}`,
    timestamp,
    contentSha256,
    canonicalMessage,
  };
}

export function verifyEd25519Signature(input: VerifyReceiptInput): VerifyReceiptResult {
  const verifiedAt = new Date().toISOString();
  const timestamp = (input.timestamp ?? '').trim();

  if (!timestamp) {
    return {
      valid: false,
      keyId: null,
      algorithm: 'Ed25519',
      contentSha256: null,
      timestamp,
      canonicalMessage: null,
      verifiedOffline: true,
      verifiedAt,
      reason: 'Missing signature timestamp (X-OilPriceAPI-Signature-Timestamp).',
    };
  }

  let resolvedSha256: string | null = null;
  if (input.rawBody !== undefined) {
    const computed = sha256Hex(input.rawBody);
    if (input.contentSha256 && input.contentSha256.trim().toLowerCase() !== computed) {
      return {
        valid: false,
        keyId: null,
        algorithm: 'Ed25519',
        contentSha256: computed,
        timestamp,
        canonicalMessage: null,
        verifiedOffline: true,
        verifiedAt,
        reason: 'Content SHA-256 digest mismatch: body does not match X-OilPriceAPI-Content-SHA256.',
      };
    }
    resolvedSha256 = computed;
  } else if (input.contentSha256) {
    const trimmedHex = input.contentSha256.trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(trimmedHex)) {
      return {
        valid: false,
        keyId: null,
        algorithm: 'Ed25519',
        contentSha256: null,
        timestamp,
        canonicalMessage: null,
        verifiedOffline: true,
        verifiedAt,
        reason: 'Invalid content_sha256: expected 64-character hex string.',
      };
    }
    resolvedSha256 = trimmedHex;
  } else {
    return {
      valid: false,
      keyId: null,
      algorithm: 'Ed25519',
      contentSha256: null,
      timestamp,
      canonicalMessage: null,
      verifiedOffline: true,
      verifiedAt,
      reason: 'Either rawBody or contentSha256 must be provided.',
    };
  }

  let signatureBytes: Buffer;
  try {
    ({ signatureBytes } = parseSignatureHeader(input.signature ?? ''));
  } catch (err) {
    return {
      valid: false,
      keyId: null,
      algorithm: 'Ed25519',
      contentSha256: resolvedSha256,
      timestamp,
      canonicalMessage: `${timestamp}.${resolvedSha256}`,
      verifiedOffline: true,
      verifiedAt,
      reason: err instanceof Error ? err.message : 'Malformed signature header.',
    };
  }

  const ed25519Keys = (input.jwks?.keys ?? []).filter(
    (k) => k && k.kty === 'OKP' && k.crv === 'Ed25519' && typeof k.x === 'string' && k.x.length > 0,
  );

  if (ed25519Keys.length === 0) {
    return {
      valid: false,
      keyId: null,
      algorithm: 'Ed25519',
      contentSha256: resolvedSha256,
      timestamp,
      canonicalMessage: `${timestamp}.${resolvedSha256}`,
      verifiedOffline: true,
      verifiedAt,
      reason: 'No Ed25519 (OKP) keys found in JWKS document.',
    };
  }

  const candidateKeys = input.keyId
    ? ed25519Keys.filter((k) => k.kid === input.keyId)
    : ed25519Keys;

  if (candidateKeys.length === 0) {
    return {
      valid: false,
      keyId: input.keyId ?? null,
      algorithm: 'Ed25519',
      contentSha256: resolvedSha256,
      timestamp,
      canonicalMessage: `${timestamp}.${resolvedSha256}`,
      verifiedOffline: true,
      verifiedAt,
      reason: `Key ID "${input.keyId}" not found in JWKS document.`,
    };
  }

  const canonicalMessageBuffer = buildCanonicalMessage(timestamp, resolvedSha256);
  const canonicalMessage = canonicalMessageBuffer.toString('utf8');

  for (const jwk of candidateKeys) {
    try {
      const publicKey = createPublicKey({
        key: {
          kty: 'OKP',
          crv: 'Ed25519',
          x: jwk.x,
        },
        format: 'jwk',
      });

      const ok = verify(null, canonicalMessageBuffer, publicKey, signatureBytes);
      if (ok) {
        return {
          valid: true,
          keyId: jwk.kid ?? null,
          algorithm: 'Ed25519',
          contentSha256: resolvedSha256,
          timestamp,
          canonicalMessage,
          verifiedOffline: true,
          verifiedAt,
        };
      }
    } catch {
      // Try next key in JWKS
    }
  }

  return {
    valid: false,
    keyId: candidateKeys.length === 1 ? candidateKeys[0].kid ?? null : null,
    algorithm: 'Ed25519',
    contentSha256: resolvedSha256,
    timestamp,
    canonicalMessage,
    verifiedOffline: true,
    verifiedAt,
    reason: 'Ed25519 cryptographic signature verification failed.',
  };
}

interface CachedJwksEntry {
  jwks: JwksDocument;
  etag: string | null;
  expiresAt: number;
}

export type FetchLike = (
  input: string,
  init?: { method?: string; headers?: Record<string, string> },
) => Promise<{
  status: number;
  ok: boolean;
  headers: { get(name: string): string | null };
  text(): Promise<string>;
}>;

export class JwksCache {
  private readonly store = new Map<string, CachedJwksEntry>();

  constructor(private readonly ttlMs: number = DEFAULT_JWKS_TTL_MS) {}

  clear(): void {
    this.store.clear();
  }

  set(url: string, jwks: JwksDocument, etag: string | null = null): void {
    this.store.set(url, {
      jwks,
      etag,
      expiresAt: Date.now() + this.ttlMs,
    });
  }

  async getKeys(
    jwksUrl: string = DEFAULT_JWKS_URL,
    fetchImpl: FetchLike = globalThis.fetch as unknown as FetchLike,
    forceRefresh: boolean = false,
  ): Promise<{ jwks: JwksDocument; fromCache: boolean }> {
    const existing = this.store.get(jwksUrl);
    if (!forceRefresh && existing && existing.expiresAt > Date.now()) {
      return { jwks: existing.jwks, fromCache: true };
    }

    const headers: Record<string, string> = {
      Accept: 'application/json',
      'X-OPA-Source': 'n8n-nodes-oilpriceapi',
    };
    if (existing?.etag) {
      headers['If-None-Match'] = existing.etag;
    }

    const response = await fetchImpl(jwksUrl, { method: 'GET', headers });

    if (response.status === 304 && existing) {
      this.store.set(jwksUrl, {
        ...existing,
        expiresAt: Date.now() + this.ttlMs,
      });
      return { jwks: existing.jwks, fromCache: true };
    }

    if (!response.ok) {
      throw new Error(
        `Failed to fetch OilPriceAPI JWKS from ${jwksUrl}: HTTP ${response.status}`,
      );
    }

    const raw = await response.text();
    const parsed = JSON.parse(raw) as JwksDocument;
    if (!parsed || !Array.isArray(parsed.keys)) {
      throw new Error(`Invalid JWKS response from ${jwksUrl}: missing "keys" array.`);
    }

    this.set(jwksUrl, parsed, response.headers.get('etag'));
    return { jwks: parsed, fromCache: false };
  }
}

export const defaultJwksCache = new JwksCache();

export async function verifyEd25519ReceiptWithJwksUrl(
  params: Omit<VerifyReceiptInput, 'jwks'> & {
    jwksUrl?: string;
    cache?: JwksCache;
    fetchImpl?: FetchLike;
  },
): Promise<VerifyReceiptResult & { jwksFromCache: boolean }> {
  const cache = params.cache ?? defaultJwksCache;
  const jwksUrl = params.jwksUrl ?? DEFAULT_JWKS_URL;
  const { jwks, fromCache } = await cache.getKeys(
    jwksUrl,
    params.fetchImpl ?? (globalThis.fetch as unknown as FetchLike),
  );
  const result = verifyEd25519Signature({
    rawBody: params.rawBody,
    contentSha256: params.contentSha256,
    timestamp: params.timestamp,
    signature: params.signature,
    keyId: params.keyId,
    jwks,
  });
  return { ...result, jwksFromCache: fromCache };
}
