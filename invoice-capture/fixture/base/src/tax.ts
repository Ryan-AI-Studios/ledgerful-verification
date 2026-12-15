export const TAX_RATES: Record<string, number> = { standard: 0.2, reduced: 0.05, zero: 0 };

export function taxFor(amountCents: number, band: string = "standard"): number {
  const rate = TAX_RATES[band];
  if (rate === undefined) throw new Error(`unknown tax band: ${band}`);
  return Math.round(amountCents * rate);
}
