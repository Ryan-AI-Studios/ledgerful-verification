import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { brotliDecompressSync } from "node:zlib";

const [rawPath, envelopePath] = process.argv.slice(2);
const raw = readFileSync(rawPath);
const envelope = readFileSync(envelopePath);
if (envelope.length <= 4 || envelope.readUInt32BE(0) !== 0x455a4252) {
  throw new Error("Unexpected EZBR framing");
}

const payload = envelope.subarray(4);
const { buffer: decompressed, engine } = brotliDecompressSync(payload, {
  info: true,
  maxOutputLength: raw.length,
});
if (engine.bytesWritten !== payload.length || !decompressed.equals(raw)) {
  throw new Error("EZBR payload did not decode exactly to the retained ESZIP");
}

const sha256 = (data) => createHash("sha256").update(data).digest("hex");
process.stdout.write(JSON.stringify({
  magic: "EZBR",
  ezbr_bytes: envelope.length,
  ezbr_sha256: sha256(envelope),
  decompressed_eszip_sha256: sha256(decompressed),
}));
