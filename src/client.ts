import { createHash } from 'node:crypto';
import { extractReceiptFromHeaders, type SignatureReceipt } from './crypto';

export const DEFAULT_BASE_URL = 'https://api.oilpriceapi.com';
export const DEFAULT_CREDIT_PACK_URL =
  'https://www.oilpriceapi.com/pricing?utm_source=n8n&utm_medium=402_recovery';
export const CLIENT_USER_AGENT = 'n8n-nodes-oilpriceapi/1.0.0';

export interface HttpResponseLike {
  status: number;
  ok: boolean;
  headers: {
    get(name: string): string | null;
    forEach?(callback: (value: string, key: string) => void): void;
  };
  text(): Promise<string>;
}

export type HttpFetchLike = (
  input: string,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
  },
) => Promise<HttpResponseLike>;

export interface CachedResponseEntry {
  etag: string;
  rawBody: string;
  data: unknown;
  receipt: SignatureReceipt;
  headers: Record<string, string>;
  cachedAt: string;
}

export class EtagCache {
  private readonly entries = new Map<string, CachedResponseEntry>();

  constructor(private readonly maxEntries: number = 500) {}

  get(key: string): CachedResponseEntry | undefined {
    return this.entries.get(key);
  }

  set(key: string, entry: CachedResponseEntry): void {
    if (this.entries.size >= this.maxEntries && !this.entries.has(key)) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey !== undefined) {
        this.entries.delete(oldestKey);
      }
    }
    this.entries.set(key, entry);
  }

  clear(): void {
    this.entries.clear();
  }

  get size(): number {
    return this.entries.size;
  }
}

export const defaultEtagCache = new EtagCache();

export interface PaymentRequiredRecovery {
  statusCode: 402;
  code: string;
  message: string;
  creditPackCheckoutUrl: string;
  creditPackPriceUsd: number;
  billingStatus: string | null;
  retryGuidance: string | null;
  rawError: unknown;
}

export class OilPriceApiHttpError extends Error {
  readonly statusCode: number;
  readonly code: string;
  readonly creditPackCheckoutUrl: string | null;
  readonly billingStatus: string | null;
  readonly retryGuidance: string | null;
  readonly responseBody: unknown;
  readonly recovery: PaymentRequiredRecovery | null;

  constructor(params: {
    message: string;
    statusCode: number;
    code: string;
    creditPackCheckoutUrl?: string | null;
    billingStatus?: string | null;
    retryGuidance?: string | null;
    responseBody?: unknown;
    recovery?: PaymentRequiredRecovery | null;
  }) {
    super(params.message);
    this.name = 'OilPriceApiHttpError';
    this.statusCode = params.statusCode;
    this.code = params.code;
    this.creditPackCheckoutUrl = params.creditPackCheckoutUrl ?? null;
    this.billingStatus = params.billingStatus ?? null;
    this.retryGuidance = params.retryGuidance ?? null;
    this.responseBody = params.responseBody ?? null;
    this.recovery = params.recovery ?? null;
  }
}

export interface ApiRequestOptions {
  baseUrl?: string;
  path: string;
  method?: 'GET' | 'POST';
  query?: Record<string, string | number | boolean | undefined>;
  body?: unknown;
  apiKey?: string;
  useEtagCache?: boolean;
  etagCache?: EtagCache;
  fetchImpl?: HttpFetchLike;
}

export interface ApiRequestResult {
  httpStatus: number;
  url: string;
  cacheHit: boolean;
  demoMode: boolean;
  data: unknown;
  rawBody: string;
  headers: Record<string, string>;
  receipt: SignatureReceipt;
  billingStatus: string | null;
  billingWarning: string | null;
}

function collectHeaders(headers: HttpResponseLike['headers']): Record<string, string> {
  const result: Record<string, string> = {};
  if (typeof headers.forEach === 'function') {
    headers.forEach((value, key) => {
      result[key.toLowerCase()] = value;
    });
  } else {
    const known = [
      'etag',
      'x-oilpriceapi-signature',
      'x-oilpriceapi-signature-timestamp',
      'x-oilpriceapi-content-sha256',
      'x-oilpriceapi-signature-key-id',
      'x-oilpriceapi-billing-status',
      'x-request-id',
      'x-demo-mode',
      'x-ratelimit-limit',
      'x-ratelimit-remaining',
      'x-ratelimit-reset',
      'retry-after',
      'content-type',
    ];
    for (const name of known) {
      const value = headers.get(name);
      if (value !== null) {
        result[name] = value;
      }
    }
  }
  return result;
}

export function buildBillingWarning(billingStatus: string | null): string | null {
  if (!billingStatus) {
    return null;
  }
  const normalized = billingStatus.trim().toLowerCase();
  if (!normalized || normalized === 'ok' || normalized === 'active') {
    return null;
  }
  return `OilPriceAPI billing status warning (${billingStatus}): check quota or top up with a $9 credit pack at ${DEFAULT_CREDIT_PACK_URL}`;
}

function extractCreditPackUrl(payload: Record<string, unknown>): string {
  const nestedData =
    payload.data && typeof payload.data === 'object'
      ? (payload.data as Record<string, unknown>)
      : null;

  const candidates = [
    payload.credit_pack_checkout_url,
    nestedData?.credit_pack_checkout_url,
    payload.checkout_url,
    nestedData?.checkout_url,
    payload.upgrade_url,
    nestedData?.upgrade_url,
  ];

  for (const candidate of candidates) {
    if (typeof candidate === 'string' && candidate.trim().length > 0) {
      return candidate.trim();
    }
  }
  return DEFAULT_CREDIT_PACK_URL;
}

function buildCacheKey(url: string, apiKey?: string): string {
  const scope = apiKey
    ? createHash('sha256').update(apiKey).digest('hex').slice(0, 12)
    : 'demo';
  return `${scope}:${url}`;
}

export function buildUrl(
  baseUrl: string,
  path: string,
  query?: Record<string, string | number | boolean | undefined>,
): string {
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const cleanPath = path.startsWith('/') ? path : `/${path}`;
  const url = new URL(`${cleanBase}${cleanPath}`);

  if (query) {
    for (const [key, value] of Object.entries(query)) {
      if (value !== undefined && value !== '') {
        url.searchParams.set(key, String(value));
      }
    }
  }

  return url.toString();
}

export async function requestOilPriceApi(
  options: ApiRequestOptions,
): Promise<ApiRequestResult> {
  const method = options.method ?? 'GET';
  const baseUrl = options.baseUrl?.trim() || DEFAULT_BASE_URL;
  const url = buildUrl(baseUrl, options.path, options.query);
  const fetchImpl = options.fetchImpl ?? (globalThis.fetch as unknown as HttpFetchLike);
  const etagCache = options.etagCache ?? defaultEtagCache;
  const useEtagCache = method === 'GET' && (options.useEtagCache ?? true);
  const cacheKey = buildCacheKey(url, options.apiKey);

  const requestHeaders: Record<string, string> = {
    Accept: 'application/json',
    'User-Agent': CLIENT_USER_AGENT,
    'X-OPA-Source': 'n8n-nodes-oilpriceapi',
  };

  if (options.apiKey && options.apiKey.trim().length > 0) {
    requestHeaders.Authorization = `Token ${options.apiKey.trim()}`;
  }

  let serializedBody: string | undefined;
  if (method === 'POST' && options.body !== undefined) {
    requestHeaders['Content-Type'] = 'application/json';
    serializedBody = JSON.stringify(options.body);
  }

  const cached = useEtagCache ? etagCache.get(cacheKey) : undefined;
  if (cached?.etag) {
    requestHeaders['If-None-Match'] = cached.etag;
  }

  const response = await fetchImpl(url, {
    method,
    headers: requestHeaders,
    body: serializedBody,
  });

  const headers = collectHeaders(response.headers);
  const billingStatus = headers['x-oilpriceapi-billing-status'] ?? null;

  if (response.status === 304 && cached) {
    const mergedBillingStatus = billingStatus ?? cached.receipt.billingStatus;
    return {
      httpStatus: 304,
      url,
      cacheHit: true,
      demoMode: !options.apiKey || cached.headers['x-demo-mode'] === 'true',
      data: cached.data,
      rawBody: cached.rawBody,
      headers: { ...cached.headers, ...headers },
      receipt: {
        ...cached.receipt,
        billingStatus: mergedBillingStatus,
      },
      billingStatus: mergedBillingStatus,
      billingWarning: buildBillingWarning(mergedBillingStatus),
    };
  }

  const rawBody = await response.text();
  let parsedBody: unknown = null;
  try {
    parsedBody = rawBody.length > 0 ? JSON.parse(rawBody) : null;
  } catch {
    parsedBody = rawBody;
  }

  if (response.status === 402) {
    const payload =
      parsedBody && typeof parsedBody === 'object'
        ? (parsedBody as Record<string, unknown>)
        : {};
    const creditPackCheckoutUrl = extractCreditPackUrl(payload);
    const code =
      typeof payload.code === 'string'
        ? payload.code
        : typeof payload.error === 'string'
          ? payload.error
          : 'PAYMENT_REQUIRED';
    const retryGuidance =
      typeof payload.retry_guidance === 'string'
        ? payload.retry_guidance
        : 'Quota exhausted. Do not retry until quota resets or top up with a $9 credit pack.';
    const serverMsg =
      typeof payload.message === 'string'
        ? payload.message
        : 'API allowance exhausted (HTTP 402 Payment Required).';

    const recovery: PaymentRequiredRecovery = {
      statusCode: 402,
      code,
      message: serverMsg,
      creditPackCheckoutUrl,
      creditPackPriceUsd: 9,
      billingStatus,
      retryGuidance,
      rawError: parsedBody,
    };

    throw new OilPriceApiHttpError({
      statusCode: 402,
      code,
      creditPackCheckoutUrl,
      billingStatus,
      retryGuidance,
      responseBody: parsedBody,
      recovery,
      message: `${serverMsg} Top up instantly with a $9 credit pack: ${creditPackCheckoutUrl}`,
    });
  }

  if (!response.ok) {
    const payload =
      parsedBody && typeof parsedBody === 'object'
        ? (parsedBody as Record<string, unknown>)
        : {};
    const code =
      typeof payload.code === 'string'
        ? payload.code
        : typeof payload.error === 'string'
          ? payload.error
          : `HTTP_${response.status}`;
    const serverMsg =
      typeof payload.message === 'string'
        ? payload.message
        : typeof payload.error === 'string'
          ? payload.error
          : `OilPriceAPI request failed with HTTP ${response.status}`;

    throw new OilPriceApiHttpError({
      statusCode: response.status,
      code,
      billingStatus,
      retryGuidance:
        typeof payload.retry_guidance === 'string' ? payload.retry_guidance : null,
      responseBody: parsedBody,
      message: serverMsg,
    });
  }

  const receipt = extractReceiptFromHeaders(headers, rawBody);
  const billingWarning = buildBillingWarning(billingStatus);

  if (useEtagCache && receipt.etag) {
    etagCache.set(cacheKey, {
      etag: receipt.etag,
      rawBody,
      data: parsedBody,
      receipt,
      headers,
      cachedAt: new Date().toISOString(),
    });
  }

  return {
    httpStatus: response.status,
    url,
    cacheHit: false,
    demoMode: !options.apiKey || headers['x-demo-mode'] === 'true',
    data: parsedBody,
    rawBody,
    headers,
    receipt,
    billingStatus,
    billingWarning,
  };
}
