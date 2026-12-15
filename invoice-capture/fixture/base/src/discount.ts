export function discountFor(amountCents: number, percent: number): number {
  if (percent <= 0) return 0;
  return Math.round((amountCents * percent) / 100);
}
