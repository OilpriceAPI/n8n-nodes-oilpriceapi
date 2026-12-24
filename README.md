# n8n-nodes-oilpriceapi

Official [n8n](https://n8n.io) community node for **[OilPriceAPI](https://www.oilpriceapi.com)** — live energy prices, freight fuel surcharge receipts, marine bunker prices, futures curves, U.S. well production, and **100% offline Ed25519 cryptographic signature verification**.

Built with **zero runtime dependencies** (uses Node.js built-in `fetch` and `node:crypto`).

## Installation

### In n8n (Community Nodes UI)

1. Open **Settings → Community Nodes** in your n8n instance.
2. Select **Install**.
3. Enter `n8n-nodes-oilpriceapi` and confirm.

### Via npm (self-hosted n8n)

```bash
npm install n8n-nodes-oilpriceapi
```

## Authentication (Keyless Demo or API Key)

- **Keyless Demo Mode**: Leave credentials empty to immediately test `Get Latest Price`, `Get Batch Prices`, `Calculate Fuel Surcharge` (national DOE retail diesel), and `Verify Ed25519 Signature` against OilPriceAPI's keyless `/v1/demo/prices` endpoints (25 requests/day per IP).
- **Authenticated Mode**: Create an **OilPriceAPI** credential with your API key from [oilpriceapi.com/signup](https://www.oilpriceapi.com/signup). Requests authenticate with `Authorization: Token <API_KEY>`.

## Supported Operations

| Operation | Endpoint | Highlights |
| --- | --- | --- |
| **Get Latest Price** | `GET /v1/prices/latest` (or keyless `/v1/demo/prices/{code}`) | Automatic `ETag` / `If-None-Match` (`304 Not Modified`) caching, Ed25519 receipt extraction, `X-OilPriceAPI-Billing-Status` warning, and `$9` `credit_pack_checkout_url` recovery on HTTP `402`. |
| **Get Batch Prices** | `POST /v1/prices/batch` | Fetch up to 50 commodity codes in one request (or up to 20 free codes in keyless demo mode). |
| **Get Historical Price** | `GET /v1/prices/historical` | Supports point-in-time `as_of`, relative `past` windows (`7d`, `30d`, `1y`), explicit date ranges, and intervals (`hourly`, `daily`, `weekly`, `month`). |
| **Calculate Fuel Surcharge** | `GET /v1/fuel-surcharge/calculate` (or keyless `DIESEL_RETAIL_USD`) | Computes freight FSC `%` (`floor` / `ceil` / `exact`) or `$/mile` (`mpg`), optional shipment dollars, and attaches the audit-ready signed receipt. |
| **Verify Ed25519 Signature** | Offline (`node:crypto` + `/.well-known/jwks.json`) | Verifies `X-OilPriceAPI-Signature` (`v1=<base64url>`) against canonical `${timestamp}.${content_sha256_hex}` using cached JWKS or inline JWKS JSON — zero network call required when JWKS is cached or supplied inline. |
| **Get Bunker Fuels** | `GET /v1/prices/marine-fuels/latest` | Marine fuel grades (`VLSFO`, `HFO_380`, `HFO_180`, `MGO_05S`, `MGO_01S`) by UN/LOCODE port (`SGSIN`, `NLRTM`, `USHOU`). |
| **Get Futures Curve** | `GET /v1/futures/{benchmark}` | Brent, WTI, WTI Forward Curve, Natural Gas, RBOB, Oman, ICE Brent, ICE WTI, EUA Carbon. |
| **Get Well Production & Drilling** | `GET /v1/well-production/*`, `/v1/drilling-intelligence/latest` | U.S. well production summaries, state breakdowns, top producers, and drilling intelligence. |

## Offline Ed25519 Verification Specification

OilPriceAPI signs API responses with Ed25519 and publishes its public JWK Set at:

```text
https://api.oilpriceapi.com/.well-known/jwks.json
```

The canonical signed message is:

```text
${X-OilPriceAPI-Signature-Timestamp}.${lowercase_hex_sha256(raw_response_body)}
```

And the signature header is formatted as:

```text
X-OilPriceAPI-Signature: v1=<base64url_64_byte_ed25519_signature>
```

Any 1-byte modification to the response body, timestamp, or signature fails verification offline via `node:crypto`.

## Quota & HTTP 402 Recovery

- **ETag / 304 Caching**: Enabled by default on `GET` operations so scheduled n8n polling workflows automatically send `If-None-Match` and reuse cached payloads + receipts when prices have not changed.
- **Billing Warnings**: When `X-OilPriceAPI-Billing-Status` indicates an upcoming quota threshold or billing notice, the node emits `billingStatus` and `billingWarning` fields in the output item.
- **402 Payment Required**: Surfaces the `$9` instant top-up `credit_pack_checkout_url`, `code`, and `retryGuidance` both in error details and in structured output when **Continue On Fail** is enabled.

## Development

```bash
npm install
npm run typecheck
npm run build
npm test
```

## License

MIT © 2026 Metiri Labs LLC
