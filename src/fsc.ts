export type FscMethod = 'percent' | 'per_mile';
export type FscRounding = 'floor' | 'ceil' | 'exact';

export interface FuelSurchargeInput {
  currentDieselPrice: number;
  basePrice: number;
  method: FscMethod;
  increment?: number;
  percentPerIncrement?: number;
  rounding?: FscRounding;
  mpg?: number;
  linehaulAmount?: number;
  miles?: number;
  region?: string;
  observedAt?: string | null;
}

export interface FuelSurchargeResult {
  method: FscMethod;
  region: string;
  currentDieselPrice: number;
  basePrice: number;
  deltaPerGallon: number;
  rounding?: FscRounding;
  increment?: number;
  percentPerIncrement?: number;
  steps?: number;
  mpg?: number;
  surchargePercent: number | null;
  surchargePerMile: number | null;
  linehaulAmount: number | null;
  miles: number | null;
  surchargeDollars: number | null;
  formula: string;
  observedAt: string | null;
  calculatedAt: string;
}

function roundTo(value: number, decimals: number): number {
  const factor = 10 ** decimals;
  return Math.round((value + Number.EPSILON) * factor) / factor;
}

function assertFiniteNumber(value: unknown, fieldName: string): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    throw new Error(`Invalid ${fieldName}: must be a finite number.`);
  }
  return value;
}

export function calculateFuelSurcharge(input: FuelSurchargeInput): FuelSurchargeResult {
  const currentDieselPrice = assertFiniteNumber(input.currentDieselPrice, 'currentDieselPrice');
  const basePrice = assertFiniteNumber(input.basePrice, 'basePrice');

  if (currentDieselPrice < 0) {
    throw new Error('currentDieselPrice must be non-negative.');
  }
  if (basePrice < 0) {
    throw new Error('basePrice must be non-negative.');
  }

  const deltaPerGallon = Math.max(0, roundTo(currentDieselPrice - basePrice, 6));
  const region = input.region ?? 'national';
  const calculatedAt = new Date().toISOString();

  if (input.method === 'percent') {
    const increment = assertFiniteNumber(input.increment ?? 0.05, 'increment');
    const percentPerIncrement = assertFiniteNumber(
      input.percentPerIncrement ?? 1,
      'percentPerIncrement',
    );
    const rounding: FscRounding = input.rounding ?? 'floor';

    if (increment < 0.001) {
      throw new Error('increment must be at least 0.001 USD/gallon.');
    }
    if (percentPerIncrement < 0) {
      throw new Error('percentPerIncrement must be non-negative.');
    }

    const rawSteps = deltaPerGallon / increment;
    const nearestInt = Math.round(rawSteps);
    const isExactInteger = Math.abs(rawSteps - nearestInt) < 1e-9;

    let steps: number;
    if (rounding === 'exact') {
      steps = roundTo(rawSteps, 6);
    } else if (rounding === 'ceil') {
      steps = isExactInteger ? nearestInt : Math.ceil(rawSteps);
    } else {
      steps = isExactInteger ? nearestInt : Math.floor(rawSteps);
    }

    const surchargePercent = roundTo(steps * percentPerIncrement, 4);
    const linehaulAmount =
      input.linehaulAmount !== undefined
        ? assertFiniteNumber(input.linehaulAmount, 'linehaulAmount')
        : null;
    const surchargeDollars =
      linehaulAmount !== null ? roundTo((linehaulAmount * surchargePercent) / 100, 2) : null;

    return {
      method: 'percent',
      region,
      currentDieselPrice: roundTo(currentDieselPrice, 4),
      basePrice: roundTo(basePrice, 4),
      deltaPerGallon: roundTo(deltaPerGallon, 4),
      rounding,
      increment,
      percentPerIncrement,
      steps,
      surchargePercent,
      surchargePerMile: null,
      linehaulAmount,
      miles: null,
      surchargeDollars,
      formula: `${rounding}(max(0, ${currentDieselPrice.toFixed(3)} - ${basePrice.toFixed(3)}) / ${increment}) * ${percentPerIncrement}% = ${surchargePercent}%`,
      observedAt: input.observedAt ?? null,
      calculatedAt,
    };
  }

  if (input.method === 'per_mile') {
    const mpg = assertFiniteNumber(input.mpg ?? 6.5, 'mpg');
    if (mpg < 1) {
      throw new Error('mpg must be at least 1.');
    }

    const surchargePerMile = roundTo(deltaPerGallon / mpg, 4);
    const miles =
      input.miles !== undefined ? assertFiniteNumber(input.miles, 'miles') : null;
    const surchargeDollars = miles !== null ? roundTo(surchargePerMile * miles, 2) : null;

    return {
      method: 'per_mile',
      region,
      currentDieselPrice: roundTo(currentDieselPrice, 4),
      basePrice: roundTo(basePrice, 4),
      deltaPerGallon: roundTo(deltaPerGallon, 4),
      mpg,
      surchargePercent: null,
      surchargePerMile,
      linehaulAmount: null,
      miles,
      surchargeDollars,
      formula: `max(0, ${currentDieselPrice.toFixed(3)} - ${basePrice.toFixed(3)}) / ${mpg} MPG = $${surchargePerMile.toFixed(4)}/mile`,
      observedAt: input.observedAt ?? null,
      calculatedAt,
    };
  }

  throw new Error(`Unsupported fuel surcharge method: ${String(input.method)}`);
}
