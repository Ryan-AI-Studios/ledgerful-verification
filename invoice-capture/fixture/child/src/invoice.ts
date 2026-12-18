import { taxFor } from "./tax.ts";
import { discountFor } from "./discount.ts";

export interface Line {
  unitCents: number;
  quantity: number;
  band?: string;
}

export interface InvoiceTotal {
  netCents: number;
  taxCents: number;
  discountCents: number;
  totalCents: number;
}

export function invoiceTotal(lines: Line[], discountPercent: number = 0): InvoiceTotal {
  let net = 0;
  let tax = 0;
  for (const line of lines) {
    const amount = line.unitCents * line.quantity;
    net += amount;
    tax += taxFor(amount, line.band);
  }
  const discount = discountFor(net, discountPercent);
  return {
    netCents: net,
    taxCents: tax,
    discountCents: discount,
    totalCents: net + tax - discount,
  };
}
