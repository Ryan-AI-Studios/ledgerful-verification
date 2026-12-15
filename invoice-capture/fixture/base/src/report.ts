import { invoiceTotal, type Line } from "./invoice.ts";

export interface InvoiceRecord {
  id: string;
  lines: Line[];
}

export function monthlyReport(invoices: InvoiceRecord[]) {
  let totalCents = 0;
  for (const invoice of invoices) {
    totalCents += invoiceTotal(invoice.lines).totalCents;
  }
  return { invoiceCount: invoices.length, totalCents };
}
