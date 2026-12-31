"""The sample shop project: its commit history, the rules files and the one change.

HISTORY is a list of (commit message, {path: content or [(old, new), ...]}).
"""

PACKAGE = """{
  "name": "corner-shop-api",
  "version": "1.4.0",
  "private": true,
  "type": "module",
  "scripts": {
    "start": "node src/server.js",
    "test": "node --test"
  },
  "dependencies": {
    "express": "^4.21.0"
  }
}
"""

README = """# Corner shop API

A small shop backend: product catalog, cart quotes and orders.
All money is kept as integer cents. Run the tests with `node --test`.
"""

SERVER = """import app from './app.js';

const port = Number(process.env.PORT ?? 3000);
app.listen(port, () => console.log(`shop api on ${port}`));
"""

APP_V1 = """import express from 'express';

const app = express();
app.use(express.json());

function health(req, res) {
  res.json({ ok: true });
}

app.get('/health', health);

export default app;
"""

STORE_V1 = """const products = new Map([
  ['mug', { sku: 'mug', name: 'Enamel mug', priceCents: 1400 }],
  ['tee', { sku: 'tee', name: 'Shop tee', priceCents: 2200 }],
  ['tote', { sku: 'tote', name: 'Canvas tote', priceCents: 1800 }],
]);

export function listProducts() {
  return [...products.values()];
}

export function findProduct(sku) {
  return products.get(sku);
}
"""

CATALOG = """import { Router } from 'express';
import { listProducts, findProduct } from '../store.js';

const router = Router();

function getProducts(req, res) {
  res.json(listProducts());
}

function getProduct(req, res) {
  const product = findProduct(req.params.sku);
  if (!product) return res.status(404).json({ error: 'unknown product' });
  res.json(product);
}

router.get('/', getProducts);
router.get('/:sku', getProduct);

export default router;
"""

MONEY = """export function roundCents(value) {
  return Math.round(value);
}

export function formatCents(cents) {
  return (cents / 100).toFixed(2);
}
"""

PRICING_V1 = """export function priceOrder(lines) {
  let subtotalCents = 0;
  for (const line of lines) {
    subtotalCents += line.priceCents * line.quantity;
  }
  return { subtotalCents, totalCents: subtotalCents };
}
"""

CART = """import { Router } from 'express';
import { findProduct } from '../store.js';
import { priceOrder } from '../pricing.js';

const router = Router();

export function toLines(items) {
  return items.map((item) => {
    const product = findProduct(item.sku);
    return { sku: item.sku, priceCents: product.priceCents, quantity: item.quantity };
  });
}

function quoteCart(req, res) {
  res.json(priceOrder(toLines(req.body.items), req.body.coupon));
}

router.post('/quote', quoteCart);

export default router;
"""

PRICING_TEST_V1 = """import test from 'node:test';
import assert from 'node:assert/strict';
import { priceOrder } from '../src/pricing.js';

const line = (priceCents, quantity = 1) => ({ sku: 'x', priceCents, quantity });

test('adds up the lines', () => {
  assert.equal(priceOrder([line(1400, 2), line(2200)]).subtotalCents, 5000);
});
"""

TAX = """import { roundCents } from './money.js';

const RATE = 0.08;

export function taxFor(cents) {
  return roundCents(cents * RATE);
}
"""

TAX_TEST = """import test from 'node:test';
import assert from 'node:assert/strict';
import { taxFor } from '../src/tax.js';

test('charges eight percent', () => {
  assert.equal(taxFor(1000), 80);
});
"""

ORDERS = """import { Router } from 'express';
import requireApiKey from '../middleware/apiKey.js';
import { priceOrder } from '../pricing.js';
import { saveOrder, findOrder } from '../store.js';
import { toLines } from './cart.js';

const router = Router();
router.use(requireApiKey);

function createOrder(req, res) {
  const lines = toLines(req.body.items);
  const price = priceOrder(lines, req.body.coupon);
  res.status(201).json(saveOrder(lines, price));
}

function getOrder(req, res) {
  const order = findOrder(req.params.id);
  if (!order) return res.status(404).json({ error: 'unknown order' });
  res.json(order);
}

router.post('/', createOrder);
router.get('/:id', getOrder);

export default router;
"""

API_KEY = """export default function requireApiKey(req, res, next) {
  if (req.get('x-api-key') !== process.env.SHOP_API_KEY) {
    return res.status(401).json({ error: 'missing or wrong API key' });
  }
  next();
}
"""

MIGRATION = """CREATE TABLE orders (
  id TEXT PRIMARY KEY,
  subtotal_cents INTEGER NOT NULL,
  total_cents INTEGER NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE order_lines (
  order_id TEXT NOT NULL REFERENCES orders (id),
  sku TEXT NOT NULL,
  quantity INTEGER NOT NULL
);
"""

DISCOUNTS = """import { roundCents } from './money.js';

const COUPONS = { WELCOME10: 0.1, STAFF25: 0.25 };

export function discountFor(subtotalCents, coupon) {
  const rate = COUPONS[coupon] ?? 0;
  return roundCents(subtotalCents * rate);
}
"""

DISCOUNTS_TEST = """import test from 'node:test';
import assert from 'node:assert/strict';
import { discountFor } from '../src/discounts.js';

test('takes ten percent for WELCOME10', () => {
  assert.equal(discountFor(5000, 'WELCOME10'), 500);
});

test('ignores an unknown coupon', () => {
  assert.equal(discountFor(5000, 'NOPE'), 0);
});
"""

INVOICE = """import { priceOrder } from './pricing.js';
import { formatCents } from './money.js';

export function invoiceSummary(order) {
  const price = priceOrder(order.lines, order.coupon);
  const rows = order.lines.map((l) => `${l.quantity} x ${l.sku}`);
  rows.push(`total ${formatCents(price.totalCents)}`);
  return rows.join('\\n');
}
"""

INVOICE_TEST = """import test from 'node:test';
import assert from 'node:assert/strict';
import { invoiceSummary } from '../src/invoice.js';

test('ends with the total', () => {
  const text = invoiceSummary({ lines: [{ sku: 'mug', priceCents: 1400, quantity: 1 }] });
  assert.match(text, /total \\d+\\.\\d\\d$/);
});
"""

OPENAPI = """openapi: 3.0.3
info:
  title: Corner shop API
  version: 1.4.0
paths:
  /health:
    get:
      summary: Liveness check
      responses:
        '200': { description: ok }
  /products:
    get:
      summary: List products
      responses:
        '200': { description: product list }
  /products/{sku}:
    get:
      summary: One product
      parameters:
        - { name: sku, in: path, required: true, schema: { type: string } }
      responses:
        '200': { description: product }
        '404': { description: unknown product }
  /cart/quote:
    post:
      summary: Price a cart
      responses:
        '200': { description: price breakdown }
  /orders:
    post:
      summary: Place an order
      security: [{ apiKey: [] }]
      responses:
        '201': { description: created }
  /orders/{id}:
    get:
      summary: One order
      security: [{ apiKey: [] }]
      parameters:
        - { name: id, in: path, required: true, schema: { type: string } }
      responses:
        '200': { description: order }
        '404': { description: unknown order }
components:
  securitySchemes:
    apiKey: { type: apiKey, in: header, name: x-api-key }
"""

CI = """name: ci
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci
      - run: npm test
"""

P = "src/pricing.js"
PT = "test/pricing.test.js"
A = "src/app.js"


def append(files_end, text):
    """Append a test after the current last lines of the pricing test file."""
    return (files_end, files_end + "\n" + text)


HISTORY = [
    ("Scaffold the shop API with a health check", {
        "package.json": PACKAGE, "README.md": README, ".gitignore": "node_modules/\n.ledgerful/\n",
        "src/server.js": SERVER, A: APP_V1}),
    ("Add the product catalog", {
        "src/store.js": STORE_V1, "src/routes/catalog.js": CATALOG,
        A: [("import express from 'express';\n", "import express from 'express';\nimport catalog from './routes/catalog.js';\n"),
            ("app.get('/health', health);\n", "app.get('/health', health);\napp.use('/products', catalog);\n")]}),
    ("Add cart quotes", {
        "src/money.js": MONEY, P: PRICING_V1, "src/routes/cart.js": CART, PT: PRICING_TEST_V1,
        A: [("catalog.js';\n", "catalog.js';\nimport cart from './routes/cart.js';\n"),
            ("catalog);\n", "catalog);\napp.use('/cart', cart);\n")]}),
    ("Add sales tax to quotes", {
        "src/tax.js": TAX, "test/tax.test.js": TAX_TEST,
        P: [("export function", "import { taxFor } from './tax.js';\n\nexport function"),
            ("  return { subtotalCents, totalCents: subtotalCents };\n",
             "  const taxCents = taxFor(subtotalCents);\n  return { subtotalCents, taxCents, totalCents: subtotalCents + taxCents };\n")],
        PT: [append('  assert.equal(priceOrder([line(1400, 2), line(2200)]).subtotalCents, 5000);\n});\n', "test('adds tax to the total', () => {\n  assert.equal(priceOrder([line(1000)]).taxCents, 80);\n});\n")]}),
    ("Add orders behind an API key", {
        "src/routes/orders.js": ORDERS, "src/middleware/apiKey.js": API_KEY, "migrations/001_orders.sql": MIGRATION,
        "src/store.js": [("]);\n", "]);\nconst orders = new Map();\n"),
                         ("export function findProduct", "export function saveOrder(lines, price) {\n  const order = { id: `o-${orders.size + 1}`, lines, ...price };\n  orders.set(order.id, order);\n  return order;\n}\n\nexport function findOrder(id) {\n  return orders.get(id);\n}\n\nexport function findProduct")],
        A: [("cart.js';\n", "cart.js';\nimport orders from './routes/orders.js';\n"),
            ("cart);\n", "cart);\napp.use('/orders', orders);\n")]}),
    ("Add coupon codes", {
        "src/discounts.js": DISCOUNTS, "test/discounts.test.js": DISCOUNTS_TEST,
        P: [("import { taxFor }", "import { discountFor } from './discounts.js';\nimport { taxFor }"),
            ("priceOrder(lines) {", "priceOrder(lines, coupon) {"),
            ("  const taxCents = taxFor(subtotalCents);\n  return { subtotalCents, taxCents, totalCents: subtotalCents + taxCents };\n",
             "  const discountCents = discountFor(subtotalCents, coupon);\n  const taxCents = taxFor(subtotalCents - discountCents);\n  const totalCents = subtotalCents - discountCents + taxCents;\n  return { subtotalCents, discountCents, taxCents, totalCents };\n")],
        PT: [append("test('adds tax to the total', () => {\n  assert.equal(priceOrder([line(1000)]).taxCents, 80);\n});\n", "test('takes the coupon off before tax', () => {\n  assert.equal(priceOrder([line(1000)], 'WELCOME10').taxCents, 72);\n});\n")]}),
    ("Charge flat shipping, free from 50.00", {
        P: [("export function priceOrder", "const SHIPPING_CENTS = 600;\nconst FREE_SHIPPING_FROM_CENTS = 5000;\n\nexport function priceOrder"),
            ("  const totalCents = subtotalCents - discountCents + taxCents;\n  return { subtotalCents, discountCents, taxCents, totalCents };\n",
             "  const shippingCents = subtotalCents >= FREE_SHIPPING_FROM_CENTS ? 0 : SHIPPING_CENTS;\n  const totalCents = subtotalCents - discountCents + taxCents + shippingCents;\n  return { subtotalCents, discountCents, taxCents, shippingCents, totalCents };\n")],
        PT: [append("test('takes the coupon off before tax', () => {\n  assert.equal(priceOrder([line(1000)], 'WELCOME10').taxCents, 72);\n});\n", "test('charges shipping under 50.00', () => {\n  assert.equal(priceOrder([line(1400)]).shippingCents, 600);\n});\n"),
             append("test('charges shipping under 50.00', () => {\n  assert.equal(priceOrder([line(1400)]).shippingCents, 600);\n});\n", "test('ships an order of exactly 50.00 for free', () => {\n  assert.equal(priceOrder([line(2500, 2)]).shippingCents, 0);\n});\n")]}),
    ("Add invoice summaries for fulfilment", {
        "src/invoice.js": INVOICE, "test/invoice.test.js": INVOICE_TEST}),
    ("Reject quantities below one", {
        P: [("  for (const line of lines) {\n", "  for (const line of lines) {\n    if (!Number.isInteger(line.quantity) || line.quantity < 1) {\n      throw new RangeError(`bad quantity for ${line.sku}`);\n    }\n")],
        PT: [append("test('ships an order of exactly 50.00 for free', () => {\n  assert.equal(priceOrder([line(2500, 2)]).shippingCents, 0);\n});\n", "test('rejects a zero quantity', () => {\n  assert.throws(() => priceOrder([line(100, 0)]), RangeError);\n});\n")]}),
    ("Reject an empty order", {
        P: [("  let subtotalCents = 0;\n", "  if (lines.length === 0) {\n    throw new RangeError('an order needs at least one line');\n  }\n  let subtotalCents = 0;\n")],
        PT: [append("test('rejects a zero quantity', () => {\n  assert.throws(() => priceOrder([line(100, 0)]), RangeError);\n});\n", "test('rejects an empty order', () => {\n  assert.throws(() => priceOrder([]), RangeError);\n});\n")]}),
    ("Never discount more than the subtotal", {
        P: [("  const discountCents = discountFor(subtotalCents, coupon);\n", "  const discountCents = Math.min(discountFor(subtotalCents, coupon), subtotalCents);\n")],
        "src/discounts.js": [("COUPONS[coupon] ?? 0;", "Object.hasOwn(COUPONS, coupon) ? COUPONS[coupon] : 0;")],
        PT: [append("test('rejects an empty order', () => {\n  assert.throws(() => priceOrder([]), RangeError);\n});\n", "test('never goes below zero', () => {\n  assert.ok(priceOrder([line(1)], 'STAFF25').totalCents >= 0);\n});\n")]}),
    ("Describe the API in OpenAPI", {"openapi.yaml": OPENAPI}),
    ("Run the tests in CI", {".github/workflows/ci.yml": CI}),
]

RULES = {
    ".ledgerful/policy.toml": """[rules]
require_signed_entries = true
no_pending_tx = true
verification_must_pass = false
max_risk_without_adr = "off"
fail_on = "off"
""",
    ".ledgerful/architecture.toml": """schema_version = 1

[[components]]
name = "http"
paths = ["src/app.js", "src/server.js", "src/routes/**", "src/middleware/**"]

[[components]]
name = "domain"
paths = ["src/pricing.js", "src/discounts.js", "src/tax.js", "src/money.js", "src/invoice.js"]

[[components]]
name = "data"
paths = ["src/store.js"]

[[rules]]
id = "routes-do-not-touch-storage"
effect = "forbid"
from = "http"
to = "data"

[[rules]]
id = "pricing-knows-no-http"
effect = "forbid"
from = "domain"
to = "http"
""",
}

# The change: free shipping is judged after the coupon. The first attempt uses ">".
EDIT_BROKEN = [(
    "  const shippingCents = subtotalCents >= FREE_SHIPPING_FROM_CENTS ? 0 : SHIPPING_CENTS;\n",
    "  const payableCents = subtotalCents - discountCents;\n  const shippingCents = payableCents > FREE_SHIPPING_FROM_CENTS ? 0 : SHIPPING_CENTS;\n")]
EDIT_FIXED = [("payableCents > FREE_SHIPPING_FROM_CENTS", "payableCents >= FREE_SHIPPING_FROM_CENTS")]
EDIT_TEST = [append("test('never goes below zero', () => {\n  assert.ok(priceOrder([line(1)], 'STAFF25').totalCents >= 0);\n});\n", "test('charges shipping when a coupon drops the order under 50.00', () => {\n  assert.equal(priceOrder([line(2500, 2)], 'WELCOME10').shippingCents, 600);\n});\n")]

ADR_DOC = """
## Decision: money is integer cents

Every amount in the API and in the database is a whole number of cents.
"""
