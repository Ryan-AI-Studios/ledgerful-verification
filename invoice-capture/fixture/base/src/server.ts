import express, { type Request, type Response } from "express";
import { invoiceTotal } from "./invoice.ts";
import { monthlyReport } from "./report.ts";

export const app = express();

export function createInvoice(req: Request, res: Response) {
  const total = invoiceTotal(req.body.lines);
  res.status(201).json({ id: req.body.id, ...total });
}

export function getReport(req: Request, res: Response) {
  const report = monthlyReport(req.body.invoices ?? []);
  res.json(report);
}

export function health(req: Request, res: Response) {
  res.json({ ok: true });
}

app.get("/health", health);
app.post("/invoices", createInvoice);
app.post("/reports/monthly", getReport);
