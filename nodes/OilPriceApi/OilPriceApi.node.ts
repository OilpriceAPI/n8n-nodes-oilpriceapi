import type {
  IDataObject,
  IExecuteFunctions,
  INodeExecutionData,
  INodeType,
  INodeTypeDescription,
} from 'n8n-workflow';
import { NodeOperationError } from 'n8n-workflow';
import {
  DEFAULT_BASE_URL,
  defaultEtagCache,
  OilPriceApiHttpError,
  requestOilPriceApi,
  type ApiRequestResult,
  type EtagCache,
  type HttpFetchLike,
} from '../../src/client';
import {
  DEFAULT_JWKS_URL,
  defaultJwksCache,
  verifyEd25519ReceiptWithJwksUrl,
  verifyEd25519Signature,
  type JwksCache,
  type JwksDocument,
} from '../../src/crypto';
import {
  calculateFuelSurcharge,
  type FscMethod,
  type FscRounding,
} from '../../src/fsc';

export interface OilPriceApiNodeRuntimeDeps {
  fetchImpl?: HttpFetchLike;
  etagCache?: EtagCache;
  jwksCache?: JwksCache;
}

function buildOutputPayload(
  res: ApiRequestResult,
  extra: IDataObject = {},
): IDataObject {
  const payload: IDataObject = {
    httpStatus: res.httpStatus,
    cacheHit: res.cacheHit,
    demoMode: res.demoMode,
    url: res.url,
    data: res.data as IDataObject,
    rawBody: res.rawBody,
    receipt: res.receipt as unknown as IDataObject,
    ...extra,
  };

  if (res.billingStatus !== null) {
    payload.billingStatus = res.billingStatus;
  }
  if (res.billingWarning !== null) {
    payload.billingWarning = res.billingWarning;
  }
  return payload;
}

async function resolveCredentials(
  ctx: IExecuteFunctions,
): Promise<{ apiKey: string; baseUrl: string }> {
  try {
    const creds = await ctx.getCredentials('oilPriceApi');
    return {
      apiKey: typeof creds?.apiKey === 'string' ? creds.apiKey.trim() : '',
      baseUrl:
        typeof creds?.baseUrl === 'string' && creds.baseUrl.trim().length > 0
          ? creds.baseUrl.trim()
          : DEFAULT_BASE_URL,
    };
  } catch {
    return {
      apiKey: '',
      baseUrl: DEFAULT_BASE_URL,
    };
  }
}

export class OilPriceApi implements INodeType {
  private readonly runtimeDeps: OilPriceApiNodeRuntimeDeps;

  constructor(runtimeDeps: OilPriceApiNodeRuntimeDeps = {}) {
    this.runtimeDeps = runtimeDeps;
  }

  description: INodeTypeDescription = {
    displayName: 'OilPriceAPI',
    name: 'oilPriceApi',
    icon: 'file:oilpriceapi.svg',
    group: ['transform'],
    version: 1,
    subtitle: '={{$parameter["operation"]}}',
    description:
      'Live energy prices, freight fuel surcharge receipts, bunker/futures/well production data, and offline Ed25519 cryptographic verification.',
    defaults: {
      name: 'OilPriceAPI',
    },
    inputs: ['main'],
    outputs: ['main'],
    credentials: [
      {
        name: 'oilPriceApi',
        required: false,
      },
    ],
    properties: [
      {
        displayName: 'Operation',
        name: 'operation',
        type: 'options',
        noDataExpression: true,
        options: [
          {
            name: 'Get Latest Price',
            value: 'getLatestPrice',
            description:
              'Fetch latest commodity price (keyless demo or API key) with ETag 304 caching and Ed25519 receipt',
            action: 'Get latest energy price',
          },
          {
            name: 'Get Batch Prices',
            value: 'getBatchPrices',
            description: 'Fetch up to 50 commodity prices in a single request (/v1/prices/batch)',
            action: 'Get batch commodity prices',
          },
          {
            name: 'Get Historical Price',
            value: 'getHistoricalPrice',
            description: 'Fetch historical prices with point-in-time as_of support',
            action: 'Get historical energy price',
          },
          {
            name: 'Calculate Fuel Surcharge',
            value: 'calculateFuelSurcharge',
            description:
              'Calculate freight fuel surcharge (% or $/mile) from live DOE diesel with an audit-ready signed receipt',
            action: 'Calculate freight fuel surcharge',
          },
          {
            name: 'Verify Ed25519 Signature',
            value: 'verifySignature',
            description:
              'Verify an OilPriceAPI Ed25519 receipt 100% offline using node:crypto and cached JWKS',
            action: 'Verify Ed25519 signature offline',
          },
          {
            name: 'Get Bunker Fuels',
            value: 'getBunkerFuels',
            description: 'Fetch latest marine/bunker fuel prices by UN/LOCODE port',
            action: 'Get marine bunker fuel prices',
          },
          {
            name: 'Get Futures Curve',
            value: 'getFutures',
            description: 'Fetch energy futures curve (Brent, WTI, Natural Gas, RBOB, Oman, Carbon)',
            action: 'Get energy futures curve',
          },
          {
            name: 'Get Well Production & Drilling',
            value: 'getWellProduction',
            description: 'Fetch U.S. well production summaries, state breakdowns, or drilling intelligence',
            action: 'Get well production and drilling data',
          },
        ],
        default: 'getLatestPrice',
      },

      // --- Get Latest Price ---
      {
        displayName: 'Commodity Code',
        name: 'commodityCode',
        type: 'string',
        default: 'BRENT_CRUDE_USD',
        required: true,
        displayOptions: {
          show: {
            operation: ['getLatestPrice'],
          },
        },
        description:
          'Commodity code (e.g. BRENT_CRUDE_USD, WTI_USD, DIESEL_RETAIL_USD, NATURAL_GAS_USD) or comma-separated codes',
      },
      {
        displayName: 'Use Keyless Demo Mode When No API Key',
        name: 'useDemoFallback',
        type: 'boolean',
        default: true,
        displayOptions: {
          show: {
            operation: ['getLatestPrice', 'getBatchPrices', 'calculateFuelSurcharge'],
          },
        },
        description:
          'Whether to call keyless /v1/demo/prices endpoints automatically when no API key credential is configured',
      },
      {
        displayName: 'Enable ETag / 304 Caching',
        name: 'useEtagCache',
        type: 'boolean',
        default: true,
        displayOptions: {
          show: {
            operation: [
              'getLatestPrice',
              'getHistoricalPrice',
              'calculateFuelSurcharge',
              'getBunkerFuels',
              'getFutures',
              'getWellProduction',
            ],
          },
        },
        description:
          'Whether to send If-None-Match from prior ETag and return cached data on HTTP 304 Not Modified',
      },
      {
        displayName: 'Verify Ed25519 Receipt Automatically',
        name: 'autoVerifyReceipt',
        type: 'boolean',
        default: false,
        displayOptions: {
          show: {
            operation: ['getLatestPrice', 'calculateFuelSurcharge'],
          },
        },
        description:
          'Whether to verify X-OilPriceAPI-Signature offline against cached /.well-known/jwks.json when signature headers are present',
      },

      // --- Get Batch Prices ---
      {
        displayName: 'Commodity Codes (Comma-Separated)',
        name: 'batchCodes',
        type: 'string',
        default: 'BRENT_CRUDE_USD,WTI_USD,DIESEL_RETAIL_USD,NATURAL_GAS_USD',
        required: true,
        displayOptions: {
          show: {
            operation: ['getBatchPrices'],
          },
        },
        description: 'Comma-separated list of up to 50 commodity codes (20 in keyless demo mode)',
      },

      // --- Get Historical Price ---
      {
        displayName: 'Commodity Code',
        name: 'historicalCode',
        type: 'string',
        default: 'BRENT_CRUDE_USD',
        required: true,
        displayOptions: {
          show: {
            operation: ['getHistoricalPrice'],
          },
        },
        description: 'Commodity code (or comma-separated list up to 5 codes)',
      },
      {
        displayName: 'As Of (Point-in-Time ISO-8601)',
        name: 'asOf',
        type: 'string',
        default: '',
        placeholder: '2026-06-01T00:00:00Z',
        displayOptions: {
          show: {
            operation: ['getHistoricalPrice'],
          },
        },
        description: 'Optional point-in-time as_of parameter for reproducible audit queries',
      },
      {
        displayName: 'Past Window',
        name: 'past',
        type: 'string',
        default: '30d',
        displayOptions: {
          show: {
            operation: ['getHistoricalPrice'],
          },
        },
        description: 'Relative window such as 7d, 30d, 6m, or 1y (ignored when start/end dates are supplied)',
      },
      {
        displayName: 'Start Date (YYYY-MM-DD)',
        name: 'startDate',
        type: 'string',
        default: '',
        displayOptions: {
          show: {
            operation: ['getHistoricalPrice'],
          },
        },
        description: 'Optional inclusive UTC start date',
      },
      {
        displayName: 'End Date (YYYY-MM-DD)',
        name: 'endDate',
        type: 'string',
        default: '',
        displayOptions: {
          show: {
            operation: ['getHistoricalPrice'],
          },
        },
        description: 'Optional inclusive UTC end date',
      },
      {
        displayName: 'Interval',
        name: 'interval',
        type: 'options',
        options: [
          { name: 'Daily', value: 'daily' },
          { name: 'Hourly', value: 'hourly' },
          { name: 'Weekly', value: 'weekly' },
          { name: 'Monthly', value: 'month' },
        ],
        default: 'daily',
        displayOptions: {
          show: {
            operation: ['getHistoricalPrice'],
          },
        },
      },

      // --- Calculate Fuel Surcharge ---
      {
        displayName: 'Calculation Method',
        name: 'fscMethod',
        type: 'options',
        options: [
          { name: 'Percentage of Linehaul (%)', value: 'percent' },
          { name: 'Per Mile ($/mile)', value: 'per_mile' },
        ],
        default: 'percent',
        displayOptions: {
          show: {
            operation: ['calculateFuelSurcharge'],
          },
        },
      },
      {
        displayName: 'Base Diesel Price ($/gal)',
        name: 'basePrice',
        type: 'number',
        typeOptions: { minValue: 0, numberPrecision: 4 },
        default: 1.25,
        required: true,
        displayOptions: {
          show: {
            operation: ['calculateFuelSurcharge'],
          },
        },
        description: 'Diesel price (USD/gallon) built into your base freight rate',
      },
      {
        displayName: 'Price Increment ($/gal)',
        name: 'increment',
        type: 'number',
        typeOptions: { minValue: 0.001, numberPrecision: 4 },
        default: 0.05,
        displayOptions: {
          show: {
            operation: ['calculateFuelSurcharge'],
            fscMethod: ['percent'],
          },
        },
      },
      {
        displayName: 'Percent Per Increment (%)',
        name: 'percentPerIncrement',
        type: 'number',
        typeOptions: { minValue: 0, numberPrecision: 4 },
        default: 1,
        displayOptions: {
          show: {
            operation: ['calculateFuelSurcharge'],
            fscMethod: ['percent'],
          },
        },
      },
      {
        displayName: 'Rounding',
        name: 'rounding',
        type: 'options',
        options: [
          { name: 'Floor (Completed Steps Only)', value: 'floor' },
          { name: 'Ceil (Count Partial Step)', value: 'ceil' },
          { name: 'Exact (No Banding)', value: 'exact' },
        ],
        default: 'floor',
        displayOptions: {
          show: {
            operation: ['calculateFuelSurcharge'],
            fscMethod: ['percent'],
          },
        },
      },
      {
        displayName: 'Fleet MPG',
        name: 'mpg',
        type: 'number',
        typeOptions: { minValue: 1, numberPrecision: 2 },
        default: 6.5,
        displayOptions: {
          show: {
            operation: ['calculateFuelSurcharge'],
            fscMethod: ['per_mile'],
          },
        },
      },
      {
        displayName: 'DOE Region',
        name: 'fscRegion',
        type: 'options',
        options: [
          { name: 'National (U.S. Average)', value: 'national' },
          { name: 'East Coast (PADD 1)', value: 'east-coast' },
          { name: 'Midwest (PADD 2)', value: 'midwest' },
          { name: 'Gulf Coast (PADD 3)', value: 'gulf-coast' },
          { name: 'Rocky Mountain (PADD 4)', value: 'rocky-mountain' },
          { name: 'West Coast (PADD 5)', value: 'west-coast' },
          { name: 'California', value: 'california' },
        ],
        default: 'national',
        displayOptions: {
          show: {
            operation: ['calculateFuelSurcharge'],
          },
        },
      },
      {
        displayName: 'Linehaul Amount (USD, Optional)',
        name: 'linehaulAmount',
        type: 'number',
        typeOptions: { minValue: 0, numberPrecision: 2 },
        default: 0,
        displayOptions: {
          show: {
            operation: ['calculateFuelSurcharge'],
            fscMethod: ['percent'],
          },
        },
        description: 'Optional shipment linehaul charge in USD to compute surcharge dollars',
      },
      {
        displayName: 'Shipment Miles (Optional)',
        name: 'miles',
        type: 'number',
        typeOptions: { minValue: 0, numberPrecision: 2 },
        default: 0,
        displayOptions: {
          show: {
            operation: ['calculateFuelSurcharge'],
            fscMethod: ['per_mile'],
          },
        },
        description: 'Optional shipment distance in miles to compute surcharge dollars',
      },

      // --- Verify Ed25519 Signature ---
      {
        displayName: 'Raw Response Body',
        name: 'rawBody',
        type: 'string',
        default: '',
        displayOptions: {
          show: {
            operation: ['verifySignature'],
          },
        },
        description:
          'Exact raw JSON response body bytes received from OilPriceAPI (provide this or Content SHA-256)',
      },
      {
        displayName: 'Content SHA-256 Hex (Optional)',
        name: 'contentSha256',
        type: 'string',
        default: '',
        displayOptions: {
          show: {
            operation: ['verifySignature'],
          },
        },
        description: 'Lowercase hex SHA-256 digest from X-OilPriceAPI-Content-SHA256',
      },
      {
        displayName: 'Signature Timestamp',
        name: 'signatureTimestamp',
        type: 'string',
        default: '',
        required: true,
        displayOptions: {
          show: {
            operation: ['verifySignature'],
          },
        },
        description: 'Signing timestamp from X-OilPriceAPI-Signature-Timestamp',
      },
      {
        displayName: 'Signature Header',
        name: 'signatureHeader',
        type: 'string',
        default: '',
        required: true,
        displayOptions: {
          show: {
            operation: ['verifySignature'],
          },
        },
        description: 'Ed25519 signature from X-OilPriceAPI-Signature (format: v1=<base64url>)',
      },
      {
        displayName: 'Key ID (Optional)',
        name: 'keyId',
        type: 'string',
        default: '',
        displayOptions: {
          show: {
            operation: ['verifySignature'],
          },
        },
        description: 'Optional JWKS kid to pin verification to a specific signing key',
      },
      {
        displayName: 'Inline JWKS JSON (Optional, Fully Offline)',
        name: 'jwksJson',
        type: 'string',
        default: '',
        displayOptions: {
          show: {
            operation: ['verifySignature'],
          },
        },
        description:
          'Optional JWKS JSON string. When omitted, fetches and caches https://api.oilpriceapi.com/.well-known/jwks.json.',
      },
      {
        displayName: 'Fail Node If Signature Is Invalid',
        name: 'failOnInvalid',
        type: 'boolean',
        default: false,
        displayOptions: {
          show: {
            operation: ['verifySignature'],
          },
        },
        description:
          'Whether to throw an error when signature verification fails instead of outputting valid: false',
      },

      // --- Get Bunker Fuels ---
      {
        displayName: 'Port Code (UN/LOCODE)',
        name: 'portCode',
        type: 'string',
        default: 'SGSIN',
        displayOptions: {
          show: {
            operation: ['getBunkerFuels'],
          },
        },
        description: 'UN/LOCODE port code such as SGSIN (Singapore), NLRTM (Rotterdam), or USHOU (Houston)',
      },
      {
        displayName: 'Fuel Type',
        name: 'fuelType',
        type: 'string',
        default: 'VLSFO',
        displayOptions: {
          show: {
            operation: ['getBunkerFuels'],
          },
        },
        description: 'Marine grade (VLSFO, HFO_380, HFO_180, MGO_05S, MGO_01S) or comma-separated list',
      },

      // --- Get Futures Curve ---
      {
        displayName: 'Futures Benchmark',
        name: 'futuresBenchmark',
        type: 'options',
        options: [
          { name: 'Brent Crude (/v1/futures/brent)', value: 'brent' },
          { name: 'WTI Crude (/v1/futures/wti)', value: 'wti' },
          { name: 'WTI Forward Curve (/v1/futures/wti/curve)', value: 'wti/curve' },
          { name: 'Natural Gas (/v1/futures/natural-gas)', value: 'natural-gas' },
          { name: 'RBOB Gasoline (/v1/futures/rbob)', value: 'rbob' },
          { name: 'Oman Crude (/v1/futures/oman)', value: 'oman' },
          { name: 'ICE Brent (/v1/futures/ice-brent)', value: 'ice-brent' },
          { name: 'ICE WTI (/v1/futures/ice-wti)', value: 'ice-wti' },
          { name: 'EUA Carbon (/v1/futures/eua-carbon)', value: 'eua-carbon' },
        ],
        default: 'brent',
        displayOptions: {
          show: {
            operation: ['getFutures'],
          },
        },
      },

      // --- Get Well Production & Drilling ---
      {
        displayName: 'Dataset',
        name: 'wellDataset',
        type: 'options',
        options: [
          { name: 'Well Production Summary (/v1/well-production/summary)', value: 'summary' },
          { name: 'Well Production by States (/v1/well-production/states)', value: 'states' },
          { name: 'Well Production by State Code (/v1/well-production/states/{state})', value: 'state' },
          { name: 'Top Producers (/v1/well-production/top-producers)', value: 'top-producers' },
          { name: 'Drilling Intelligence Latest (/v1/drilling-intelligence/latest)', value: 'drilling-latest' },
        ],
        default: 'summary',
        displayOptions: {
          show: {
            operation: ['getWellProduction'],
          },
        },
      },
      {
        displayName: 'U.S. State Code',
        name: 'stateCode',
        type: 'string',
        default: 'TX',
        displayOptions: {
          show: {
            operation: ['getWellProduction'],
            wellDataset: ['state'],
          },
        },
        description: 'Two-letter U.S. state code (e.g. TX, NM, ND, PA)',
      },
    ],
  };

  async execute(this: IExecuteFunctions): Promise<INodeExecutionData[][]> {
    const items = this.getInputData();
    const returnData: INodeExecutionData[] = [];
    const { apiKey, baseUrl } = await resolveCredentials(this);

    const selfNode = this.getNode();
    // Access runtime dependencies via closure-safe lookup if constructed via custom instance
    const nodeInstance = (OilPriceApi as unknown as { _testDeps?: OilPriceApiNodeRuntimeDeps })
      ._testDeps;
    const fetchImpl = nodeInstance?.fetchImpl;
    const etagCache = nodeInstance?.etagCache ?? defaultEtagCache;
    const jwksCache = nodeInstance?.jwksCache ?? defaultJwksCache;

    for (let i = 0; i < items.length; i++) {
      const operation = this.getNodeParameter('operation', i) as string;

      try {
        if (operation === 'getLatestPrice') {
          const commodityCode = (
            this.getNodeParameter('commodityCode', i) as string
          ).trim();
          const useDemoFallback = this.getNodeParameter(
            'useDemoFallback',
            i,
            true,
          ) as boolean;
          const useEtagCache = this.getNodeParameter('useEtagCache', i, true) as boolean;
          const autoVerifyReceipt = this.getNodeParameter(
            'autoVerifyReceipt',
            i,
            false,
          ) as boolean;

          const isSingleCode = !commodityCode.includes(',');
          const useDemo = !apiKey && useDemoFallback;
          const path = useDemo
            ? isSingleCode
              ? `/v1/demo/prices/${encodeURIComponent(commodityCode)}`
              : '/v1/demo/prices'
            : '/v1/prices/latest';
          const query = useDemo
            ? isSingleCode
              ? undefined
              : { codes: commodityCode }
            : { by_code: commodityCode };

          const res = await requestOilPriceApi({
            baseUrl,
            path,
            query,
            apiKey: useDemo ? undefined : apiKey,
            useEtagCache,
            etagCache,
            fetchImpl,
          });

          const extra: IDataObject = {};
          if (autoVerifyReceipt && res.receipt.present && res.receipt.signature && res.receipt.timestamp) {
            const jwksUrl = `${baseUrl.replace(/\/+$/, '')}/.well-known/jwks.json`;
            extra.verification = (await verifyEd25519ReceiptWithJwksUrl({
              rawBody: res.rawBody,
              contentSha256: res.receipt.contentSha256 ?? undefined,
              timestamp: res.receipt.timestamp,
              signature: res.receipt.signature,
              keyId: res.receipt.keyId ?? undefined,
              jwksUrl,
              cache: jwksCache,
              fetchImpl,
            })) as unknown as IDataObject;
          }

          returnData.push({
            json: buildOutputPayload(res, extra),
            pairedItem: { item: i },
          });
        } else if (operation === 'getBatchPrices') {
          const rawCodes = this.getNodeParameter('batchCodes', i) as string;
          const codes = rawCodes
            .split(',')
            .map((c) => c.trim())
            .filter(Boolean);

          if (codes.length === 0) {
            throw new NodeOperationError(selfNode, 'At least one commodity code is required.', {
              itemIndex: i,
            });
          }

          const useDemoFallback = this.getNodeParameter(
            'useDemoFallback',
            i,
            true,
          ) as boolean;
          const useDemo = !apiKey && useDemoFallback;

          const res = useDemo
            ? await requestOilPriceApi({
                baseUrl,
                path: '/v1/demo/prices',
                query: { codes: codes.join(',') },
                useEtagCache: true,
                etagCache,
                fetchImpl,
              })
            : await requestOilPriceApi({
                baseUrl,
                path: '/v1/prices/batch',
                method: 'POST',
                body: { codes },
                apiKey,
                useEtagCache: false,
                fetchImpl,
              });

          returnData.push({
            json: buildOutputPayload(res, { requestedCodes: codes }),
            pairedItem: { item: i },
          });
        } else if (operation === 'getHistoricalPrice') {
          const historicalCode = (
            this.getNodeParameter('historicalCode', i) as string
          ).trim();
          const asOf = (this.getNodeParameter('asOf', i, '') as string).trim();
          const past = (this.getNodeParameter('past', i, '30d') as string).trim();
          const startDate = (this.getNodeParameter('startDate', i, '') as string).trim();
          const endDate = (this.getNodeParameter('endDate', i, '') as string).trim();
          const interval = this.getNodeParameter('interval', i, 'daily') as string;
          const useEtagCache = this.getNodeParameter('useEtagCache', i, true) as boolean;

          const query: Record<string, string | undefined> = {
            by_code: historicalCode,
            interval,
            as_of: asOf || undefined,
            start_date: startDate || undefined,
            end_date: endDate || undefined,
            past: !startDate && !endDate && past ? past : undefined,
          };

          const res = await requestOilPriceApi({
            baseUrl,
            path: '/v1/prices/historical',
            query,
            apiKey,
            useEtagCache,
            etagCache,
            fetchImpl,
          });

          returnData.push({
            json: buildOutputPayload(res, { asOf: asOf || null }),
            pairedItem: { item: i },
          });
        } else if (operation === 'calculateFuelSurcharge') {
          const method = this.getNodeParameter('fscMethod', i, 'percent') as FscMethod;
          const basePrice = this.getNodeParameter('basePrice', i, 1.25) as number;
          const region = this.getNodeParameter('fscRegion', i, 'national') as string;
          const useDemoFallback = this.getNodeParameter(
            'useDemoFallback',
            i,
            true,
          ) as boolean;
          const useEtagCache = this.getNodeParameter('useEtagCache', i, true) as boolean;
          const autoVerifyReceipt = this.getNodeParameter(
            'autoVerifyReceipt',
            i,
            false,
          ) as boolean;

          const increment =
            method === 'percent'
              ? (this.getNodeParameter('increment', i, 0.05) as number)
              : undefined;
          const percentPerIncrement =
            method === 'percent'
              ? (this.getNodeParameter('percentPerIncrement', i, 1) as number)
              : undefined;
          const rounding =
            method === 'percent'
              ? (this.getNodeParameter('rounding', i, 'floor') as FscRounding)
              : undefined;
          const mpg =
            method === 'per_mile'
              ? (this.getNodeParameter('mpg', i, 6.5) as number)
              : undefined;
          const rawLinehaul =
            method === 'percent'
              ? (this.getNodeParameter('linehaulAmount', i, 0) as number)
              : 0;
          const rawMiles =
            method === 'per_mile'
              ? (this.getNodeParameter('miles', i, 0) as number)
              : 0;

          const useDemo = !apiKey && useDemoFallback;
          const res = useDemo
            ? await requestOilPriceApi({
                baseUrl,
                path: '/v1/demo/prices/DIESEL_RETAIL_USD',
                useEtagCache,
                etagCache,
                fetchImpl,
              })
            : await requestOilPriceApi({
                baseUrl,
                path: '/v1/fuel-surcharge/calculate',
                query: {
                  base_price: basePrice,
                  method,
                  increment,
                  percent_per_increment: percentPerIncrement,
                  rounding,
                  mpg,
                  region,
                  weeks: 4,
                },
                apiKey,
                useEtagCache,
                etagCache,
                fetchImpl,
              });

          const body = (res.data ?? {}) as Record<string, unknown>;
          const inner = (body.data ?? body) as Record<string, unknown>;
          const latestWeek = Array.isArray(inner.weeks)
            ? (inner.weeks[0] as Record<string, unknown> | undefined)
            : undefined;

          const dieselPriceCandidate =
            typeof inner.price === 'number'
              ? inner.price
              : typeof inner.current_diesel_price === 'number'
                ? inner.current_diesel_price
                : typeof inner.diesel_price === 'number'
                  ? inner.diesel_price
                  : typeof latestWeek?.diesel_price === 'number'
                    ? latestWeek.diesel_price
                    : typeof latestWeek?.price === 'number'
                      ? latestWeek.price
                      : null;

          if (dieselPriceCandidate === null) {
            throw new NodeOperationError(
              selfNode,
              'Could not extract DOE diesel price from OilPriceAPI response.',
              { itemIndex: i },
            );
          }

          const observedAt =
            typeof inner.observed_at === 'string'
              ? inner.observed_at
              : typeof latestWeek?.observed_at === 'string'
                ? latestWeek.observed_at
                : typeof inner.updated_at === 'string'
                  ? inner.updated_at
                  : null;

          const fsc = calculateFuelSurcharge({
            currentDieselPrice: dieselPriceCandidate,
            basePrice,
            method,
            increment,
            percentPerIncrement,
            rounding,
            mpg,
            linehaulAmount: rawLinehaul > 0 ? rawLinehaul : undefined,
            miles: rawMiles > 0 ? rawMiles : undefined,
            region,
            observedAt,
          });

          const extra: IDataObject = {
            fuelSurcharge: fsc as unknown as IDataObject,
          };

          if (autoVerifyReceipt && res.receipt.present && res.receipt.signature && res.receipt.timestamp) {
            const jwksUrl = `${baseUrl.replace(/\/+$/, '')}/.well-known/jwks.json`;
            extra.verification = (await verifyEd25519ReceiptWithJwksUrl({
              rawBody: res.rawBody,
              contentSha256: res.receipt.contentSha256 ?? undefined,
              timestamp: res.receipt.timestamp,
              signature: res.receipt.signature,
              keyId: res.receipt.keyId ?? undefined,
              jwksUrl,
              cache: jwksCache,
              fetchImpl,
            })) as unknown as IDataObject;
          }

          returnData.push({
            json: buildOutputPayload(res, extra),
            pairedItem: { item: i },
          });
        } else if (operation === 'verifySignature') {
          const rawBody = this.getNodeParameter('rawBody', i, '') as string;
          const contentSha256 = (
            this.getNodeParameter('contentSha256', i, '') as string
          ).trim();
          const signatureTimestamp = (
            this.getNodeParameter('signatureTimestamp', i) as string
          ).trim();
          const signatureHeader = (
            this.getNodeParameter('signatureHeader', i) as string
          ).trim();
          const keyId = (this.getNodeParameter('keyId', i, '') as string).trim();
          const jwksJson = (this.getNodeParameter('jwksJson', i, '') as string).trim();
          const failOnInvalid = this.getNodeParameter(
            'failOnInvalid',
            i,
            false,
          ) as boolean;

          let result;
          if (jwksJson) {
            const parsedJwks = JSON.parse(jwksJson) as JwksDocument;
            result = {
              ...verifyEd25519Signature({
                rawBody: rawBody !== '' ? rawBody : undefined,
                contentSha256: contentSha256 || undefined,
                timestamp: signatureTimestamp,
                signature: signatureHeader,
                keyId: keyId || undefined,
                jwks: parsedJwks,
              }),
              jwksFromCache: false,
            };
          } else {
            const jwksUrl =
              baseUrl !== DEFAULT_BASE_URL
                ? `${baseUrl.replace(/\/+$/, '')}/.well-known/jwks.json`
                : DEFAULT_JWKS_URL;
            result = await verifyEd25519ReceiptWithJwksUrl({
              rawBody: rawBody !== '' ? rawBody : undefined,
              contentSha256: contentSha256 || undefined,
              timestamp: signatureTimestamp,
              signature: signatureHeader,
              keyId: keyId || undefined,
              jwksUrl,
              cache: jwksCache,
              fetchImpl,
            });
          }

          if (failOnInvalid && !result.valid) {
            throw new NodeOperationError(
              selfNode,
              `Ed25519 signature verification failed: ${result.reason ?? 'invalid signature'}`,
              { itemIndex: i },
            );
          }

          returnData.push({
            json: result as unknown as IDataObject,
            pairedItem: { item: i },
          });
        } else if (operation === 'getBunkerFuels') {
          const portCode = (this.getNodeParameter('portCode', i, '') as string).trim();
          const fuelType = (this.getNodeParameter('fuelType', i, '') as string).trim();
          const useEtagCache = this.getNodeParameter('useEtagCache', i, true) as boolean;

          const res = await requestOilPriceApi({
            baseUrl,
            path: '/v1/prices/marine-fuels/latest',
            query: {
              port_code: portCode || undefined,
              fuel_type: fuelType || undefined,
            },
            apiKey,
            useEtagCache,
            etagCache,
            fetchImpl,
          });

          returnData.push({
            json: buildOutputPayload(res),
            pairedItem: { item: i },
          });
        } else if (operation === 'getFutures') {
          const benchmark = this.getNodeParameter('futuresBenchmark', i, 'brent') as string;
          const useEtagCache = this.getNodeParameter('useEtagCache', i, true) as boolean;

          const res = await requestOilPriceApi({
            baseUrl,
            path: `/v1/futures/${benchmark}`,
            apiKey,
            useEtagCache,
            etagCache,
            fetchImpl,
          });

          returnData.push({
            json: buildOutputPayload(res, { benchmark }),
            pairedItem: { item: i },
          });
        } else if (operation === 'getWellProduction') {
          const dataset = this.getNodeParameter('wellDataset', i, 'summary') as string;
          const useEtagCache = this.getNodeParameter('useEtagCache', i, true) as boolean;

          let path = '/v1/well-production/summary';
          if (dataset === 'states') {
            path = '/v1/well-production/states';
          } else if (dataset === 'state') {
            const stateCode = (this.getNodeParameter('stateCode', i, 'TX') as string)
              .trim()
              .toUpperCase();
            path = `/v1/well-production/states/${encodeURIComponent(stateCode)}`;
          } else if (dataset === 'top-producers') {
            path = '/v1/well-production/top-producers';
          } else if (dataset === 'drilling-latest') {
            path = '/v1/drilling-intelligence/latest';
          }

          const res = await requestOilPriceApi({
            baseUrl,
            path,
            apiKey,
            useEtagCache,
            etagCache,
            fetchImpl,
          });

          returnData.push({
            json: buildOutputPayload(res, { dataset }),
            pairedItem: { item: i },
          });
        } else {
          throw new NodeOperationError(selfNode, `Unsupported operation: ${operation}`, {
            itemIndex: i,
          });
        }
      } catch (error) {
        if (this.continueOnFail()) {
          if (error instanceof OilPriceApiHttpError) {
            returnData.push({
              json: {
                error: error.message,
                statusCode: error.statusCode,
                code: error.code,
                credit_pack_checkout_url: error.creditPackCheckoutUrl,
                billingStatus: error.billingStatus,
                retryGuidance: error.retryGuidance,
                recovery: error.recovery as unknown as IDataObject,
              },
              pairedItem: { item: i },
            });
            continue;
          }
          returnData.push({
            json: {
              error: error instanceof Error ? error.message : String(error),
            },
            pairedItem: { item: i },
          });
          continue;
        }

        if (error instanceof OilPriceApiHttpError) {
          throw new NodeOperationError(selfNode, error.message, {
            itemIndex: i,
            description: error.creditPackCheckoutUrl
              ? `HTTP ${error.statusCode} (${error.code}). Top up with a $9 credit pack: ${error.creditPackCheckoutUrl}`
              : `HTTP ${error.statusCode} (${error.code})`,
          });
        }
        throw error;
      }
    }

    return [returnData];
  }
}
