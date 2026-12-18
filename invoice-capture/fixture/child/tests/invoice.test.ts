import test from "node:test";
import assert from "node:assert/strict";
import { invoiceTotal } from "../src/invoice.ts";

export function testTotalsSimpleInvoice() {
  test("totals a simple invoice", () => {
    assert.equal(
      invoiceTotal([{ unitCents: 1000, quantity: 2, band: "standard" }]).totalCents,
      2400,
    );
  });
}

export function testZeroRatedBand() {
  test("adds no tax for the zero band", () => {
    assert.equal(
      invoiceTotal([{ unitCents: 500, quantity: 1, band: "zero" }]).totalCents,
      500,
    );
  });
}

export function testDiscountApplied() {
  test("subtracts a percentage discount from the invoice total", () => {
    assert.equal(
      invoiceTotal([{ unitCents: 1000, quantity: 2, band: "standard" }], 10).totalCents,
      2200,
    );
  });
}

testTotalsSimpleInvoice();
testZeroRatedBand();
testDiscountApplied();
