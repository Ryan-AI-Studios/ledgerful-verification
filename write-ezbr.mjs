import { readFileSync, writeFileSync } from "node:fs";
import { brotliCompressSync, constants } from "node:zlib";

const [rawPath, envelopePath] = process.argv.slice(2);
const raw = readFileSync(rawPath);
if (raw.length === 0 || raw.length > 32 * 1024 * 1024) {
  throw new Error("Unexpected raw ESZIP size");
}

const compressed = brotliCompressSync(raw, {
  params: { [constants.BROTLI_PARAM_QUALITY]: 6 },
});
const envelope = Buffer.concat([Buffer.from("EZBR", "ascii"), compressed]);
writeFileSync(envelopePath, envelope, { flag: "wx", mode: 0o600 });
