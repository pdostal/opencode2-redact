export const marker = "[REDACTED]";
const reference = /^(?:\$[A-Za-z_]\w*|\$\{[A-Za-z_]\w*\})$/;
const field = /^(?:.*[_-])?(?:password|passwd|passphrase|pwd|token|secret|api[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|client[_-]?secret|authorization)$/i;
export const sensitiveField = key => field.test(key.replace(/([a-z])([A-Z])/g, "$1_$2"));
const begin = /-----BEGIN ([A-Z0-9 ]*(?:KEY(?: BLOCK)?|CERTIFICATE(?: REQUEST)?|PARAMETERS|PKCS7|CMS))-----/;
const armorLine = /^(?:[A-Za-z0-9+/]+=*|=[A-Za-z0-9+/]{4}|(?:Version|Comment|Proc-Type|DEK-Info):.*|)$/;
const known = /\b(?:gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[\w]{15,}|sk-(?:[\w-]{12,})|glpat-[\w-]{10,}|xox[baprs]-[\w-]+|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[\w-]{30,}|eyJ[\w-]+\.[\w-]+\.[\w-]+)/g;

function entropyOf(token) {
  const frequencies = new Map();
  for (const c of token) frequencies.set(c, (frequencies.get(c) ?? 0) + 1);
  let entropy = 0;
  for (const count of frequencies.values()) {
    const p = count / token.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const hashRef = /^(?:[0-9a-f]{7,12}|[0-9a-f]{40}|[0-9a-f]{64})$/;
const simple = p => /^[A-Za-z]+$/.test(p) || /^\d+$/.test(p) || /^[A-Za-z]+\d+$/.test(p) || /^\d+[A-Za-z]+$/.test(p) || hashRef.test(p);

function decodeBase64(token) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(token)) return null;
  const body = token.replace(/=+$/, "");
  if (body.length % 4 === 1) return null;
  const pad = token.length - body.length;
  const expected = (4 - body.length % 4) % 4;
  if (pad !== 0 && pad !== expected) return null;
  const raw = Buffer.from(body.padEnd(body.length + expected, "="), "base64");
  return raw.toString("base64").replace(/=+$/, "") === body ? raw : null;
}
function printable(raw) {
  return raw.length > 0 && raw.every(b => b === 9 || b === 10 || b === 13 || (b >= 32 && b <= 126));
}
function decode64url(part) {
  if (!/^[A-Za-z0-9_-]+$/.test(part) || part.length % 4 === 1) return null;
  const raw = Buffer.from(part.replace(/-/g, "+").replace(/_/g, "/"), "base64");
  return raw.toString("base64url") === part ? raw : null;
}
function githubId(token) {
  if (!/^[A-Z]{1,4}_(?:kgDO|kwDO)[A-Za-z0-9_-]{8,}$/.test(token)) return false;
  const raw = decode64url(token.slice(token.indexOf("_") + 1));
  return raw !== null && raw.length >= 10 && raw.length <= 64;
}

function exempt(token) {
  return uuid.test(token) || /\d{8}T\d{4,6}Z?/i.test(token) || /^\d{4}-\d{2}-\d{2}T\d{2}$/i.test(token) ||
    githubId(token) || hashRef.test(token);
}

function generated(token) {
  if (exempt(token)) return false;
  if (/^\d[\d_-]*$/.test(token)) return token.replace(/\D/g, "").length >= 16;
  if (/^[\da-f]{32,}$/i.test(token)) return entropyOf(token) >= 3.4;
  if (!/[A-Za-z]/.test(token)) return false;
  const parts = token.split(/[-_]+/).filter(Boolean);
  const body = parts.join("");
  let digitTransitions = 0, caseTransitions = 0;
  for (let i = 1; i < body.length; i++) {
    const a = body[i - 1], b = body[i];
    if ((/[A-Za-z]/.test(a) && /\d/.test(b)) || (/\d/.test(a) && /[A-Za-z]/.test(b))) digitTransitions++;
    if ((/[a-z]/.test(a) && /[A-Z]/.test(b)) || (/[A-Z]/.test(a) && /[a-z]/.test(b))) caseTransitions++;
  }
  const randomCase = /[a-z]/.test(body) && /[A-Z]/.test(body) &&
    caseTransitions >= body.length * 0.35 && entropyOf(body) >= 3.2;
  if (parts.every(simple)) {
    const lettersOnly = parts.every(p => /^[A-Za-z]+$/.test(p));
    const camelRuns = body.match(/[a-z]{2,}/g) ?? [];
    return lettersOnly && randomCase && camelRuns.length < 2;
  }
  const lowerRuns = body.match(/[a-z]+/g) ?? [];
  if (body === body.toLowerCase()) {
    if (lowerRuns.length >= 2 && lowerRuns.every(run => run.length >= 2)) return false;
  } else if (lowerRuns.filter(run => run.length >= 2).length >= 2 &&
    lowerRuns.filter(run => run.length === 1).length <= 1) return false;
  return digitTransitions >= 2 || randomCase;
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

export function scanner() {
  const counts = {};
  function bump(source) { counts[source] = (counts[source] ?? 0) + 1; }
  function mask(value, source = "model") {
    if (!value || value === marker || reference.test(value)) return value;
    bump(source);
    return marker;
  }
  const tokenExact = /^\x01\d+\x02$/;
  function encoded(token, source, depth) {
    const raw = decodeBase64(token);
    if (!raw) return null;
    if (!printable(raw)) return token.includes("=") || (/\d/.test(token) && entropyOf(token) >= 4) ? true : null;
    const decoded = raw.toString("utf8");
    if (/^\d+:[A-Za-z]+\d+$/.test(decoded)) return false;
    if (/^[^\s:/]+:[^\s:/]+$/.test(decoded)) return true;
    if (depth >= 2) return true;
    const probed = run(decoded, source, v => !v || v === marker || reference.test(v) ? v : marker, depth + 1).clean;
    return probed !== decoded;
  }
  function run(input, source, maskValue, depth = 0) {
    if (image(input)) return { skipped: true, clean: input, kept: [] };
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
      const blockEnd = last >= 0 ? last + end.length : lines[j].length;
      const suffix = lines[j].slice(blockEnd);
      const block = j === i
        ? lines[i].slice(match.index, blockEnd)
        : [lines[i].slice(match.index), ...lines.slice(i + 1, j), lines[j].slice(0, blockEnd)].join("\n");
      lines.splice(i, j - i + 1, lines[i].slice(0, match.index) + maskValue(block, source) + suffix);
    }
    const clean = lines.join("\n")
      .replace(/(\b[a-z][a-z\d+.-]*:\/\/[^\s:/@]+:)([^\s/@]+)(@)/gi,
        (_, prefix, password) => prefix + maskValue(password, source) + "@")
      .replace(/(\bBearer\s+)([^\s,"';]+)/gi, (_, prefix, v) => prefix + maskValue(v, source))
      .replace(/(\b(?:Proxy-)?Authorization[ \t]*:[ \t]*Basic[ \t]+)([^\s,"';]+)/gi,
        (_, prefix, v) => prefix + maskValue(v, source))
      .replace(/(?<![\w.-])(["']?)((?:[\w.-]{0,128}?)(?:password|passwd|passphrase|pwd|token|secret|api[_-]?key|private[_-]?key|access[_-]?key|secret[_-]?key|authorization))\1([ \t]*[:=][ \t]*)(?![=>])(?:"((?:\\.|[^"\\])*)"|'([^']*)'|(\$\{\w+\}|\[REDACTED\]|[^\s,;'"{}]+))/gi,
        (all, quote, key, sep, double, single, bare) => {
          if (!sensitiveField(key)) return all;
          const delim = double !== undefined ? '"' : single !== undefined ? "'" : "";
          const value = double ?? single ?? bare;
          if (/^(?:Basic|Bearer|read|write|none|write-all)$/i.test(value)) return all;
          return quote + key + quote + sep + delim + maskValue(value, source) + delim;
        })
      .replace(/\b((?:ssh-|ecdsa-|sk-ssh-|sk-ecdsa-)[\w@.-]+[ \t]+)([A-Za-z0-9+/]{12,}={0,2})(?:[ \t]+[^\r\n]*)?/g, all => maskValue(all, source))
      .replace(known, token => maskValue(token, source))
      .replace(/(?<![A-Za-z0-9+/=])(?=[A-Za-z0-9+/]*\/)[A-Za-z0-9+/]{11,}={0,2}(?![A-Za-z0-9+/=])/g,
        (token, offset, input) => {
          if (exempt(token)) return token;
          const prefix = input.slice(0, offset);
          if (/(?:[A-Za-z][A-Za-z0-9+.-]*:\/\/|(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\/)[^\s"'<>?#]*$/.test(prefix)) return token;
          return encoded(token, source, depth) === true ? maskValue(token, source) : token;
        })
      // Slash splits tokens; paths and URLs are not secrets.
      .replace(/\$\{\w+\}|\$\w+|[A-Za-z0-9_+-]{11,}={0,2}/g, (token, offset, text) => {
        if (reference.test(token)) return token;
        if (exempt(token)) return token;
        const before = text[offset - 1];
        const after = text.slice(offset + token.length);
        const pathStart = before === "/" || before === "\\" || (before === "." && /[\\/]/.test(text[offset - 2] ?? ""));
        if (pathStart && /^\.[A-Za-z0-9]{1,8}(?![A-Za-z0-9])/.test(after)) return token;
        const kind = encoded(token, source, depth);
        if (kind === false) return token;
        if (kind === true) return maskValue(token, source);
        return generated(token) ? maskValue(token, source) : token;
      });
    return { skipped: false, clean, kept };
  }
  function restore(value, kept) {
    return kept.length ? value.replace(/\x00(\d+)\x00/g, (_, i) => kept[+i]) : value;
  }
  function text(input, source = "model") {
    if (typeof input !== "string") return input;
    const result = run(input, source, mask);
    if (result.skipped) return input;
    return restore(result.clean, result.kept);
  }
  function analyze(input, source = "model") {
    if (typeof input !== "string" || image(input)) return { text: input, matches: [] };
    const values = [];
    const tokenMask = (value, src = source) => {
      if (!value || value === marker || reference.test(value) || tokenExact.test(value)) return value;
      const id = values.push(value) - 1;
      bump(src);
      return `\x01${id}\x02`;
    };
    const result = run(input, source, tokenMask);
    const clean = restore(result.clean, result.kept);
    const newlines = [];
    for (let i = 0; i < input.length; i++) if (input.charCodeAt(i) === 10) newlines.push(i);
    const lineAt = offset => {
      let low = 0, high = newlines.length;
      while (low < high) {
        const mid = (low + high) >> 1;
        if (newlines[mid] < offset) low = mid + 1; else high = mid;
      }
      return low + 1;
    };
    const matches = [];
    const token = /\x01(\d+)\x02/g;
    let cursor = 0, originalPos = 0, match;
    while ((match = token.exec(clean))) {
      originalPos += clean.slice(cursor, match.index).length;
      const value = restore(values[+match[1]], result.kept);
      const start = originalPos;
      const end = start + value.length;
      matches.push({ start, end, line: lineAt(start) });
      originalPos = end;
      cursor = match.index + match[0].length;
    }
    const masked = clean.replace(/\x01(\d+)\x02/g, marker);
    return { text: masked, matches };
  }
  return { text, mask, analyze, get count() { return Object.values(counts).reduce((a, b) => a + b, 0); }, get counts() { return counts; } };
}
