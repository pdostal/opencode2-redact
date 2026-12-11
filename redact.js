export const marker = "[REDACTED]";
import { audit, auditOn } from "./audit.js";
const reference = /^(?:\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*\})$/;
const field = /^(?:.*[_-])?(?:password|passwd|passphrase|pwd|token|secret|api[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret|authorization)$/i;
export const sensitiveField = key => field.test(key.replace(/([a-z])([A-Z])/g, "$1_$2"));
const begin = /-----BEGIN ([A-Z0-9 ]*(?:KEY(?: BLOCK)?|CERTIFICATE(?: REQUEST)?|PARAMETERS|PKCS7|CMS))-----/;
const armorLine = /^(?:[A-Za-z0-9+/]+=*|=[A-Za-z0-9+/]{4}|(?:Version|Comment|Proc-Type|DEK-Info):.*|)$/;
const known = /\b(?:gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[\w]{15,}|sk-(?:[\w-]{12,})|glpat-[\w-]{10,}|xox[baprs]-[\w-]+|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[\w-]{30,}|eyJ[\w-]+\.[\w-]+\.[\w-]+)/g;

function generated(token) {
  if (token.length < 24 || !/[\d+/=_-]/.test(token)) return false;
  const frequencies = new Map();
  for (const c of token) frequencies.set(c, (frequencies.get(c) ?? 0) + 1);
  let entropy = 0;
  for (const count of frequencies.values()) {
    const p = count / token.length;
    entropy -= p * Math.log2(p);
  }
  return entropy >= (/^[\da-f]{32,}$/i.test(token) ? 3.4 : 4);
}

const base64 = /^[A-Za-z0-9+/=\r\n]+$/;
// Skip image/binary blobs: decoded magic bytes, not entropy.
function binary(b) {
  const head = b.subarray(0, 4).toString("latin1");
  return (b[0] === 0x89 && b[1] === 0x50) || (b[0] === 0xff && b[1] === 0xd8) ||
    head === "GIF8" || head === "%PDF" || (b[0] === 0x50 && b[1] === 0x4b) ||
    (head === "RIFF" && b.subarray(8, 12).toString("latin1") === "WEBP");
}
function image(input) {
  return input.length >= 64 && base64.test(input) && binary(Buffer.from(input.slice(0, 44), "base64"));
}

export function scanner(options = {}) {
  const { stage = "", sessionID = "" } = options;
  const counts = {};
  function mask(value, source = "model") {
    if (!value || value === marker || reference.test(value)) return value;
    counts[source] = (counts[source] ?? 0) + 1;
    return marker;
  }
  function text(input, source = "model") {
    if (image(input)) return input;
    const original = input;
    const kept = [];
    input = input
      .replace(/data:[\w.+-]+\/[\w.+-]+;base64,[A-Za-z0-9+/=\r\n]+/gi, m => `\x00${kept.push(m) - 1}\x00`)
      .replace(/[A-Za-z0-9+/=]{64,}/g, token => binary(Buffer.from(token.slice(0, 44), "base64")) ? `\x00${kept.push(token) - 1}\x00` : token);
    // Consume complete armor, including numbered lines from OpenCode's read tool.
    const lines = input.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const match = begin.exec(lines[i]);
      if (!match) continue;
      const end = "-----END " + match[1] + "-----";
      let j = i;
      while (!lines[j].includes(end) && j + 1 < lines.length) {
        const next = lines[j+1].replace(/^\s*\d+[:|]\s?/, "").trim();
        if (!next.includes(end) && !armorLine.test(next)) break;
        j++;
      }
      const last = lines[j].indexOf(end);
      const suffix = last >= 0 ? lines[j].slice(last + end.length) : "";
      lines.splice(i, j-i+1, lines[i].slice(0,match.index) + mask(match[0], source) + suffix);
    }
    const clean = lines.join("\n")
      .replace(/(\b[a-z][a-z\d+.-]*:\/\/[^\s:/@]+:)([^\s/@]+)(@)/gi,
        (_, prefix, password, at) => prefix + mask(password, source) + at)
      .replace(/(\bBearer\s+)([^\s,"';]+)/gi, (_, prefix, v) => prefix + mask(v, source))
      .replace(/(\b(?:Proxy-)?Authorization[ \t]*:[ \t]*Basic[ \t]+)([^\s,"';]+)/gi,
        (_, prefix, v) => prefix + mask(v, source))
      .replace(/(?<![\w.-])(["']?)((?:[\w.-]{0,128}?)(?:password|passwd|passphrase|pwd|token|secret|api[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|authorization))\1([ \t]*[:=][ \t]*)(?![=>])(?:"((?:\\.|[^"\\])*)"|'([^']*)'|(\$\{\w+\}|\[REDACTED\]|[^\s,;'"{}]+))/gi,
        (all, quote, key, sep, double, single, bare) => {
          if (!sensitiveField(key)) return all;
          const delim = double !== undefined ? '"' : single !== undefined ? "'" : "";
          const value = double ?? single ?? bare;
          if (/^(?:Basic|Bearer|read|write|none|write-all)$/i.test(value)) return all;
          return quote + key + quote + sep + delim + mask(value, source) + delim;
        })
      .replace(/\b((?:ssh-|ecdsa-|sk-ssh-|sk-ecdsa-)[\w@.-]+[ \t]+)([A-Za-z0-9+/]{12,}={0,2})(?:[ \t]+[^\r\n]*)?/g, all => mask(all, source))
      .replace(known, token => mask(token, source))
      // Slash splits tokens; paths and URLs are not secrets.
      .replace(/\$\{\w+\}|\$\w+|[A-Za-z0-9_+-]{24,}={0,2}/g, token => !reference.test(token) && generated(token) ? mask(token, source) : token);
    const result = kept.length ? clean.replace(/\x00(\d+)\x00/g, (_, i) => kept[+i]) : clean;
    if (auditOn()) {
      const before = original.split("\n"), after = result.split("\n");
      for (let i = 0; i < Math.min(before.length, after.length); i++)
        if (before[i] !== after[i]) audit({stage, sessionID, source, line: i + 1, text: before[i]});
    }
    return result;
  }
  return { text, mask, get count() { return Object.values(counts).reduce((a, b) => a + b, 0); }, get counts() { return counts; } };
}
