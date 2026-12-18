import { taxFor } from "./tax.ts";

export interface Line {
  unitCents: number;
  quantity: number;
  band?: string;
}

export interface InvoiceTotal {
  netCents: number;
  taxCents: number;
  totalCents: number;
}

export function invoiceTotal(lines: Line[]): InvoiceTotal {
  let net = 0;
  let tax = 0;
  for (const line of lines) {
    const amount = line.unitCents * line.quantity;
    net += amount;
    tax += taxFor(amount, line.band);
  }
  return { netCents: net, taxCents: tax, totalCents: net + tax };
}
