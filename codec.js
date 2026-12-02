import { deflateSync, gunzipSync, gzipSync, inflateSync } from "node:zlib";

const supported = new Set(["identity", "gzip", "deflate"]);

function normalize(encoding) {
  return (encoding ?? "identity").trim().toLowerCase() || "identity";
}

export function supportedEncoding(encoding) {
  return supported.has(normalize(encoding));
}

export function decode(bytes, encoding) {
  const value = normalize(encoding);
  if (value === "identity") return bytes;
  if (value === "gzip") return gunzipSync(bytes);
  if (value === "deflate") return inflateSync(bytes);
  throw new Error(`Unsupported content-encoding: ${value}`);
}

export function encode(text, encoding) {
  const value = normalize(encoding);
  if (value === "identity") return text;
  if (value === "gzip") return gzipSync(text);
  if (value === "deflate") return deflateSync(text);
  throw new Error(`Unsupported content-encoding: ${value}`);
}
