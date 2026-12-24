import type {
  IAuthenticateGeneric,
  ICredentialTestRequest,
  ICredentialType,
  INodeProperties,
} from 'n8n-workflow';

export class OilPriceApi implements ICredentialType {
  name = 'oilPriceApi';
  displayName = 'OilPriceAPI';
  documentationUrl = 'https://docs.oilpriceapi.com';

  properties: INodeProperties[] = [
    {
      displayName: 'API Key',
      name: 'apiKey',
      type: 'string',
      typeOptions: {
        password: true,
      },
      default: '',
      description:
        'Your OilPriceAPI token (sent as Authorization: Token <API_KEY>). Optional for keyless demo endpoints and offline Ed25519 verification. Get a free API key at https://www.oilpriceapi.com/signup.',
    },
    {
      displayName: 'Base URL',
      name: 'baseUrl',
      type: 'string',
      default: 'https://api.oilpriceapi.com',
      description: 'Base URL for OilPriceAPI requests.',
    },
  ];

  authenticate: IAuthenticateGeneric = {
    type: 'generic',
    properties: {
      headers: {
        Authorization: '=Token {{$credentials.apiKey}}',
      },
    },
  };

  test: ICredentialTestRequest = {
    request: {
      baseURL: '={{$credentials.baseUrl}}',
      url: '/v1/prices/latest',
      qs: {
        by_code: 'BRENT_CRUDE_USD',
      },
    },
  };
}
