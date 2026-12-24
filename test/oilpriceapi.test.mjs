import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createServer } from 'node:http';
import { existsSync, readFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  buildCanonicalMessage,
  JwksCache,
  parseSignatureHeader,
  sha256Hex,
  signCanonicalReceipt,
  verifyEd25519ReceiptWithJwksUrl,
  verifyEd25519Signature,
} from '../dist/src/crypto.js';
import { calculateFuelSurcharge } from '../dist/src/fsc.js';
import {
  EtagCache,
  OilPriceApiHttpError,
  requestOilPriceApi,
} from '../dist/src/client.js';
import { OilPriceApi } from '../dist/nodes/OilPriceApi/OilPriceApi.node.js';
import { OilPriceApi as OilPriceApiCredentials } from '../dist/credentials/OilPriceApi.credentials.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');

function makeTestEd25519KeyPair(kid = 'opa-ed25519-test-v1') {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pubJwk = publicKey.export({ format: 'jwk' });
  const jwks = {
    keys: [
      {
        kty: pubJwk.kty,
        crv: pubJwk.crv,
        alg: 'EdDSA',
        use: 'sig',
        kid,
        x: pubJwk.x,
      },
    ],
  };
  return { publicKey, privateKey, jwks };
}

function createMockExecuteContext(params, { credentials = null, continueOnFail = false } = {}) {
  return {
    getInputData() {
      return [{ json: {} }];
    },
    getNodeParameter(name, _itemIndex, fallback) {
      if (Object.prototype.hasOwnProperty.call(params, name)) {
        return params[name];
      }
      return fallback;
    },
    async getCredentials(type) {
      if (type === 'oilPriceApi' && credentials) {
        return credentials;
      }
      throw new Error('No credentials');
    },
    getNode() {
      return {
        id: 'test-node-1',
        name: 'OilPriceAPI',
        type: 'n8n-nodes-oilpriceapi.oilPriceApi',
        typeVersion: 1,
        position: [0, 0],
        parameters: params,
      };
    },
    continueOnFail() {
      return continueOnFail;
    },
  };
}

test('Ed25519 offline sign and verify succeeds with canonical ${timestamp}.${content_sha256_hex}', () => {
  const { privateKey, jwks } = makeTestEd25519KeyPair('opa-ed25519-2026-v1');
  const rawBody = JSON.stringify({
    status: 'success',
    data: { code: 'DIESEL_RETAIL_USD', price: 4.786, currency: 'USD' },
  });
  const timestamp = '2026-12-24T02:45:00Z';

  const signed = signCanonicalReceipt(privateKey, rawBody, timestamp);
  assert.match(signed.signature, /^v1=[A-Za-z0-9_-]+$/);
  assert.equal(signed.contentSha256, sha256Hex(rawBody));
  assert.equal(
    buildCanonicalMessage(timestamp, signed.contentSha256).toString('utf8'),
    `${timestamp}.${signed.contentSha256}`,
  );

  const result = verifyEd25519Signature({
    rawBody,
    contentSha256: signed.contentSha256,
    timestamp,
    signature: signed.signature,
    jwks,
  });

  assert.equal(result.valid, true);
  assert.equal(result.keyId, 'opa-ed25519-2026-v1');
  assert.equal(result.algorithm, 'Ed25519');
  assert.equal(result.verifiedOffline, true);
  assert.equal(result.contentSha256, signed.contentSha256);
});

test('Ed25519 verification FAILS on 1-byte response body tamper', () => {
  const { privateKey, jwks } = makeTestEd25519KeyPair();
  const rawBody = '{"status":"success","data":{"code":"DIESEL_RETAIL_USD","price":4.786}}';
  const timestamp = '2026-12-24T02:45:00Z';
  const signed = signCanonicalReceipt(privateKey, rawBody, timestamp);

  // Flip 1 single byte in price: 4.786 -> 4.787
  const tamperedBody = '{"status":"success","data":{"code":"DIESEL_RETAIL_USD","price":4.787}}';

  const resultWithoutHeaderHash = verifyEd25519Signature({
    rawBody: tamperedBody,
    timestamp,
    signature: signed.signature,
    jwks,
  });
  assert.equal(resultWithoutHeaderHash.valid, false);

  const resultWithHeaderHash = verifyEd25519Signature({
    rawBody: tamperedBody,
    contentSha256: signed.contentSha256,
    timestamp,
    signature: signed.signature,
    jwks,
  });
  assert.equal(resultWithHeaderHash.valid, false);
  assert.match(resultWithHeaderHash.reason, /SHA-256 digest mismatch/i);
});

test('Ed25519 verification FAILS on 1-byte signature tamper, wrong timestamp, or bad prefix', () => {
  const { privateKey, jwks } = makeTestEd25519KeyPair();
  const rawBody = '{"status":"success","data":{"code":"BRENT_CRUDE_USD","price":90.48}}';
  const timestamp = '2026-12-24T02:45:00Z';
  const signed = signCanonicalReceipt(privateKey, rawBody, timestamp);

  // Flip 1 byte inside decoded signature
  const { signatureBytes } = parseSignatureHeader(signed.signature);
  signatureBytes[0] ^= 0x01;
  const tamperedSig = `v1=${signatureBytes
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '')}`;

  const badSigResult = verifyEd25519Signature({
    rawBody,
    timestamp,
    signature: tamperedSig,
    jwks,
  });
  assert.equal(badSigResult.valid, false);

  const badTsResult = verifyEd25519Signature({
    rawBody,
    timestamp: '2026-12-24T02:45:01Z',
    signature: signed.signature,
    jwks,
  });
  assert.equal(badTsResult.valid, false);

  const badPrefixResult = verifyEd25519Signature({
    rawBody,
    timestamp,
    signature: signed.signature.replace(/^v1=/, 'v2='),
    jwks,
  });
  assert.equal(badPrefixResult.valid, false);
  assert.match(badPrefixResult.reason, /v1=<base64url>/i);
});

test('Ed25519 verification supports multi-key JWKS rotation and JWKS caching with ETag', async () => {
  const key1 = makeTestEd25519KeyPair('opa-ed25519-2025-v1');
  const key2 = makeTestEd25519KeyPair('opa-ed25519-2026-v1');
  const combinedJwks = { keys: [...key1.jwks.keys, ...key2.jwks.keys] };

  let fetchCalls = 0;
  const mockFetch = async (_url, init) => {
    fetchCalls += 1;
    if (init?.headers?.['If-None-Match'] === 'W/"jwks-v1"') {
      return {
        status: 304,
        ok: false,
        headers: { get: () => null },
        text: async () => '',
      };
    }
    return {
      status: 200,
      ok: true,
      headers: { get: (h) => (h.toLowerCase() === 'etag' ? 'W/"jwks-v1"' : null) },
      text: async () => JSON.stringify(combinedJwks),
    };
  };

  const cache = new JwksCache(60_000);
  const rawBody = '{"status":"success","data":{"code":"WTI_USD","price":81.31}}';
  const timestamp = '2026-12-24T03:00:00Z';
  const signed = signCanonicalReceipt(key2.privateKey, rawBody, timestamp);

  const first = await verifyEd25519ReceiptWithJwksUrl({
    rawBody,
    timestamp,
    signature: signed.signature,
    cache,
    fetchImpl: mockFetch,
  });
  assert.equal(first.valid, true);
  assert.equal(first.keyId, 'opa-ed25519-2026-v1');
  assert.equal(first.jwksFromCache, false);
  assert.equal(fetchCalls, 1);

  const second = await verifyEd25519ReceiptWithJwksUrl({
    rawBody,
    timestamp,
    signature: signed.signature,
    cache,
    fetchImpl: mockFetch,
  });
  assert.equal(second.valid, true);
  assert.equal(second.jwksFromCache, true);
  assert.equal(fetchCalls, 1);
});

test('Fuel Surcharge calculator computes exact percent (floor, ceil, exact) and per_mile rates', () => {
  // Floor: (4.786 - 1.25) = 3.536 / 0.05 = 70.72 -> floor = 70 steps -> 35% at 0.5%/step
  const floorRes = calculateFuelSurcharge({
    currentDieselPrice: 4.786,
    basePrice: 1.25,
    method: 'percent',
    increment: 0.05,
    percentPerIncrement: 0.5,
    rounding: 'floor',
    linehaulAmount: 2000,
  });
  assert.equal(floorRes.steps, 70);
  assert.equal(floorRes.surchargePercent, 35);
  assert.equal(floorRes.surchargeDollars, 700);

  // Ceil: 70.72 -> 71 steps -> 35.5%
  const ceilRes = calculateFuelSurcharge({
    currentDieselPrice: 4.786,
    basePrice: 1.25,
    method: 'percent',
    increment: 0.05,
    percentPerIncrement: 0.5,
    rounding: 'ceil',
  });
  assert.equal(ceilRes.steps, 71);
  assert.equal(ceilRes.surchargePercent, 35.5);

  // Exact IEEE-754 boundary check: (1.40 - 1.25) / 0.05 = 3.0000000000000004
  const boundaryRes = calculateFuelSurcharge({
    currentDieselPrice: 1.4,
    basePrice: 1.25,
    method: 'percent',
    increment: 0.05,
    percentPerIncrement: 1,
    rounding: 'ceil',
  });
  assert.equal(boundaryRes.steps, 3);
  assert.equal(boundaryRes.surchargePercent, 3);

  // Below base price clamps to 0
  const zeroRes = calculateFuelSurcharge({
    currentDieselPrice: 1.1,
    basePrice: 1.25,
    method: 'percent',
    increment: 0.05,
    percentPerIncrement: 1,
  });
  assert.equal(zeroRes.deltaPerGallon, 0);
  assert.equal(zeroRes.surchargePercent, 0);

  // Per-mile: (4.786 - 1.25) / 6.5 = 0.5440 $/mile * 500 miles = $272.00
  const perMileRes = calculateFuelSurcharge({
    currentDieselPrice: 4.786,
    basePrice: 1.25,
    method: 'per_mile',
    mpg: 6.5,
    miles: 500,
  });
  assert.equal(perMileRes.surchargePerMile, 0.544);
  assert.equal(perMileRes.surchargeDollars, 272);
});

test('HTTP client handles ETag / If-None-Match 304 caching and preserves receipt headers', async () => {
  const { privateKey } = makeTestEd25519KeyPair();
  const rawBody = JSON.stringify({
    status: 'success',
    data: { code: 'BRENT_CRUDE_USD', price: 90.48 },
  });
  const timestamp = '2026-12-24T02:50:00Z';
  const signed = signCanonicalReceipt(privateKey, rawBody, timestamp);

  const seenIfNoneMatch = [];
  const mockFetch = async (_url, init) => {
    const inm = init?.headers?.['If-None-Match'] ?? null;
    seenIfNoneMatch.push(inm);
    if (inm === 'W/"etag-brent-1"') {
      return {
        status: 304,
        ok: false,
        headers: new Headers({
          etag: 'W/"etag-brent-1"',
          'x-oilpriceapi-billing-status': 'approaching_limit',
        }),
        text: async () => '',
      };
    }
    return {
      status: 200,
      ok: true,
      headers: new Headers({
        etag: 'W/"etag-brent-1"',
        'x-oilpriceapi-signature': signed.signature,
        'x-oilpriceapi-signature-timestamp': timestamp,
        'x-oilpriceapi-content-sha256': signed.contentSha256,
        'x-oilpriceapi-billing-status': 'ok',
      }),
      text: async () => rawBody,
    };
  };

  const cache = new EtagCache();
  const first = await requestOilPriceApi({
    path: '/v1/prices/latest',
    query: { by_code: 'BRENT_CRUDE_USD' },
    apiKey: 'test-token',
    etagCache: cache,
    fetchImpl: mockFetch,
  });

  assert.equal(first.httpStatus, 200);
  assert.equal(first.cacheHit, false);
  assert.equal(first.receipt.signature, signed.signature);
  assert.equal(first.billingWarning, null);

  const second = await requestOilPriceApi({
    path: '/v1/prices/latest',
    query: { by_code: 'BRENT_CRUDE_USD' },
    apiKey: 'test-token',
    etagCache: cache,
    fetchImpl: mockFetch,
  });

  assert.deepEqual(seenIfNoneMatch, [null, 'W/"etag-brent-1"']);
  assert.equal(second.httpStatus, 304);
  assert.equal(second.cacheHit, true);
  assert.deepEqual(second.data, first.data);
  assert.equal(second.receipt.signature, signed.signature);
  assert.equal(second.billingStatus, 'approaching_limit');
  assert.match(second.billingWarning, /\$9 credit pack/i);
});

test('HTTP 402 recovery surfaces $9 credit_pack_checkout_url and billing status', async () => {
  const mockFetch = async () => ({
    status: 402,
    ok: false,
    headers: new Headers({
      'x-oilpriceapi-billing-status': 'quota_exhausted',
    }),
    text: async () =>
      JSON.stringify({
        status: 'error',
        code: 'MONTHLY_QUOTA_EXCEEDED',
        message: 'Monthly request allowance exhausted.',
        credit_pack_checkout_url: 'https://checkout.stripe.com/c/pay/cs_live_credit_pack_9usd',
        retry_guidance: 'Do not retry before quota reset or buy a $9 credit pack.',
      }),
  });

  await assert.rejects(
    async () => {
      await requestOilPriceApi({
        path: '/v1/prices/latest',
        query: { by_code: 'BRENT_CRUDE_USD' },
        apiKey: 'exhausted-key',
        fetchImpl: mockFetch,
      });
    },
    (err) => {
      assert.ok(err instanceof OilPriceApiHttpError);
      assert.equal(err.statusCode, 402);
      assert.equal(err.code, 'MONTHLY_QUOTA_EXCEEDED');
      assert.equal(
        err.creditPackCheckoutUrl,
        'https://checkout.stripe.com/c/pay/cs_live_credit_pack_9usd',
      );
      assert.equal(err.billingStatus, 'quota_exhausted');
      assert.equal(err.recovery.creditPackPriceUsd, 9);
      assert.match(err.message, /\$9 credit pack/);
      assert.match(err.message, /cs_live_credit_pack_9usd/);
      return true;
    },
  );
});

test('OilPriceApi n8n node executes all operations against a live local mock server', async () => {
  const { privateKey, jwks } = makeTestEd25519KeyPair('opa-ed25519-live-test');
  const timestamp = '2026-12-24T03:15:00Z';

  const respondSigned = (res, payload, extraHeaders = {}) => {
    const raw = JSON.stringify(payload);
    const signed = signCanonicalReceipt(privateKey, raw, timestamp);
    res.writeHead(200, {
      'Content-Type': 'application/json',
      ETag: 'W/"mock-etag"',
      'X-OilPriceAPI-Signature': signed.signature,
      'X-OilPriceAPI-Signature-Timestamp': timestamp,
      'X-OilPriceAPI-Content-SHA256': signed.contentSha256,
      'X-OilPriceAPI-Signature-Key-Id': 'opa-ed25519-live-test',
      ...extraHeaders,
    });
    res.end(raw);
  };

  const server = createServer((req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (url.pathname === '/.well-known/jwks.json') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(jwks));
      return;
    }
    if (url.pathname === '/v1/demo/prices/BRENT_CRUDE_USD') {
      respondSigned(res, {
        status: 'success',
        data: { code: 'BRENT_CRUDE_USD', price: 90.48, currency: 'USD' },
      });
      return;
    }
    if (url.pathname === '/v1/prices/batch' && req.method === 'POST') {
      respondSigned(res, {
        status: 'success',
        data: {
          prices: [
            { code: 'BRENT_CRUDE_USD', price: 90.48 },
            { code: 'WTI_USD', price: 81.31 },
          ],
        },
      });
      return;
    }
    if (url.pathname === '/v1/prices/historical') {
      respondSigned(res, {
        status: 'success',
        data: {
          code: url.searchParams.get('by_code'),
          as_of: url.searchParams.get('as_of'),
          prices: [{ price: 78.2, created_at: '2026-06-01T00:00:00Z' }],
        },
      });
      return;
    }
    if (url.pathname === '/v1/demo/prices/DIESEL_RETAIL_USD') {
      respondSigned(res, {
        status: 'success',
        data: {
          code: 'DIESEL_RETAIL_USD',
          price: 4.786,
          observed_at: '2026-12-21T12:00:00Z',
        },
      });
      return;
    }
    if (url.pathname === '/v1/prices/marine-fuels/latest') {
      respondSigned(res, {
        status: 'success',
        data: { port_code: url.searchParams.get('port_code'), fuel_type: 'VLSFO', price: 612.5 },
      });
      return;
    }
    if (url.pathname === '/v1/futures/brent') {
      respondSigned(res, {
        status: 'success',
        data: { benchmark: 'brent', front_month: 90.48 },
      });
      return;
    }
    if (url.pathname === '/v1/well-production/summary') {
      respondSigned(res, {
        status: 'success',
        data: { total_wells: 412000, top_state: 'TX' },
      });
      return;
    }
    if (url.pathname === '/v1/prices/latest' && req.headers.authorization === 'Token empty_quota') {
      res.writeHead(402, {
        'Content-Type': 'application/json',
        'X-OilPriceAPI-Billing-Status': 'quota_exhausted',
      });
      res.end(
        JSON.stringify({
          code: 'MONTHLY_QUOTA_EXCEEDED',
          message: 'Quota exceeded',
          credit_pack_checkout_url: 'https://checkout.stripe.com/pay/test-9usd',
        }),
      );
      return;
    }
    res.writeHead(404);
    res.end('{}');
  });

  await new Promise((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;
  const node = new OilPriceApi();

  try {
    // 1. Keyless Latest Price + auto offline verification
    const latestCtx = createMockExecuteContext(
      {
        operation: 'getLatestPrice',
        commodityCode: 'BRENT_CRUDE_USD',
        useDemoFallback: true,
        useEtagCache: true,
        autoVerifyReceipt: true,
      },
      { credentials: { apiKey: '', baseUrl } },
    );
    const [[latestOut]] = await node.execute.call(latestCtx);
    assert.equal(latestOut.json.httpStatus, 200);
    assert.equal(latestOut.json.demoMode, true);
    assert.equal(latestOut.json.verification.valid, true);
    assert.equal(latestOut.json.verification.verifiedOffline, true);

    // 2. Batch Prices
    const batchCtx = createMockExecuteContext(
      { operation: 'getBatchPrices', batchCodes: 'BRENT_CRUDE_USD, WTI_USD' },
      { credentials: { apiKey: 'valid_token', baseUrl } },
    );
    const [[batchOut]] = await node.execute.call(batchCtx);
    assert.equal(batchOut.json.data.data.prices.length, 2);

    // 3. Historical Price with as_of
    const histCtx = createMockExecuteContext(
      {
        operation: 'getHistoricalPrice',
        historicalCode: 'BRENT_CRUDE_USD',
        asOf: '2026-06-01T00:00:00Z',
        interval: 'daily',
      },
      { credentials: { apiKey: 'valid_token', baseUrl } },
    );
    const [[histOut]] = await node.execute.call(histCtx);
    assert.equal(histOut.json.asOf, '2026-06-01T00:00:00Z');
    assert.equal(histOut.json.data.data.as_of, '2026-06-01T00:00:00Z');

    // 4. Calculate Fuel Surcharge (live DOE diesel + receipt + offline verify)
    const fscCtx = createMockExecuteContext(
      {
        operation: 'calculateFuelSurcharge',
        fscMethod: 'percent',
        basePrice: 1.25,
        increment: 0.05,
        percentPerIncrement: 0.5,
        rounding: 'floor',
        linehaulAmount: 1000,
        useDemoFallback: true,
        autoVerifyReceipt: true,
      },
      { credentials: { apiKey: '', baseUrl } },
    );
    const [[fscOut]] = await node.execute.call(fscCtx);
    assert.equal(fscOut.json.fuelSurcharge.surchargePercent, 35);
    assert.equal(fscOut.json.fuelSurcharge.surchargeDollars, 350);
    assert.equal(fscOut.json.verification.valid, true);

    // 5. Standalone Verify Ed25519 Signature node op
    const verifyCtx = createMockExecuteContext(
      {
        operation: 'verifySignature',
        rawBody: latestOut.json.rawBody,
        signatureTimestamp: latestOut.json.receipt.timestamp,
        signatureHeader: latestOut.json.receipt.signature,
      },
      { credentials: { apiKey: '', baseUrl } },
    );
    const [[verifyOut]] = await node.execute.call(verifyCtx);
    assert.equal(verifyOut.json.valid, true);

    // 6. Bunker Fuels, Futures, Well Production
    const bunkerCtx = createMockExecuteContext(
      { operation: 'getBunkerFuels', portCode: 'SGSIN', fuelType: 'VLSFO' },
      { credentials: { apiKey: 'valid_token', baseUrl } },
    );
    const [[bunkerOut]] = await node.execute.call(bunkerCtx);
    assert.equal(bunkerOut.json.data.data.port_code, 'SGSIN');

    const futuresCtx = createMockExecuteContext(
      { operation: 'getFutures', futuresBenchmark: 'brent' },
      { credentials: { apiKey: 'valid_token', baseUrl } },
    );
    const [[futuresOut]] = await node.execute.call(futuresCtx);
    assert.equal(futuresOut.json.data.data.benchmark, 'brent');

    const wellCtx = createMockExecuteContext(
      { operation: 'getWellProduction', wellDataset: 'summary' },
      { credentials: { apiKey: 'valid_token', baseUrl } },
    );
    const [[wellOut]] = await node.execute.call(wellCtx);
    assert.equal(wellOut.json.data.data.top_state, 'TX');

    // 7. 402 recovery with continueOnFail=true
    const quotaCtx = createMockExecuteContext(
      { operation: 'getLatestPrice', commodityCode: 'BRENT_CRUDE_USD' },
      { credentials: { apiKey: 'empty_quota', baseUrl }, continueOnFail: true },
    );
    const [[quotaOut]] = await node.execute.call(quotaCtx);
    assert.equal(quotaOut.json.statusCode, 402);
    assert.equal(
      quotaOut.json.credit_pack_checkout_url,
      'https://checkout.stripe.com/pay/test-9usd',
    );
    assert.equal(quotaOut.json.billingStatus, 'quota_exhausted');
  } finally {
    await new Promise((resolveClose) => server.close(resolveClose));
  }
});

test('Package metadata and built n8n community node artifacts are npm publish ready', () => {
  const pkg = JSON.parse(readFileSync(resolve(rootDir, 'package.json'), 'utf8'));
  assert.equal(pkg.name, 'n8n-nodes-oilpriceapi');
  assert.ok(pkg.keywords.includes('n8n-community-node-package'));
  assert.equal(pkg.n8n.n8nNodesApiVersion, 1);

  for (const relPath of [...pkg.n8n.credentials, ...pkg.n8n.nodes]) {
    assert.ok(existsSync(resolve(rootDir, relPath)), `Missing built n8n artifact: ${relPath}`);
  }
  assert.ok(
    existsSync(resolve(rootDir, 'dist/nodes/OilPriceApi/oilpriceapi.svg')),
    'Missing copied SVG icon in dist/',
  );

  const creds = new OilPriceApiCredentials();
  assert.equal(creds.name, 'oilPriceApi');
  assert.equal(creds.authenticate.properties.headers.Authorization, '=Token {{$credentials.apiKey}}');
});
