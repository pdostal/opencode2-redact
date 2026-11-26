import { scanner, sensitiveField } from "./redact.js";

// Within tool arguments and returned JSON, keys such as "id" are application data.
function data(value, scan, key = "") {
  if (typeof value === "string") return sensitiveField(key) ? scan.mask(value) : scan.text(value);
  if (Array.isArray(value)) return value.map(item => data(item, scan));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k,v]) => [k, data(v, scan, k)]));
  }
  return value;
}

function content(value, scan) {
  if (typeof value === "string") {
    if (/^\s*[[{]/.test(value)) {
      let parsed;
      try { parsed = JSON.parse(value); } catch { /* Ordinary text can start with a bracket. */ }
      if (parsed && typeof parsed === "object") {
        const before = scan.count;
        const clean = data(parsed, scan);
        if (scan.count !== before) return JSON.stringify(clean);
      }
    }
    return scan.text(value);
  }
  if (!Array.isArray(value)) return envelope(value, scan);
  const result = [];
  for (let i = 0; i < value.length; i++) {
    const part = value[i];
    // Join adjacent plain text fragments for detection across stream boundaries.
    if (part && typeof part.text === "string" && Object.keys(part).every(k => k === "type" || k === "text")) {
      let end = i;
      let combined = part.text;
      while (end+1 < value.length && value[end+1]?.type === part.type &&
             typeof value[end+1]?.text === "string" &&
             Object.keys(value[end+1]).every(k => k === "type" || k === "text")) {
        combined += value[++end].text;
      }
      const clean = content(combined, scan);
      if (clean !== combined) result.push({...part, text: clean});
      else result.push(...value.slice(i,end+1));
      i = end;
    } else result.push(envelope(part, scan));
  }
  return result;
}

const textFields = new Set(["text","content","instructions","system","prompt","description","output","result","arguments","reasoning_content","thinking","refusal","summary","error","message"]);
const dataFields = new Set(["args","parameters_data","json","input_json","structuredContent"]);
function envelope(value, scan) {
  if (typeof value === "string") return content(value, scan);
  if (Array.isArray(value)) return content(value, scan);
  if (!value || typeof value !== "object") return value;
  const out = {...value};
  for (const [k,v] of Object.entries(value)) {
    if (k === "arguments" && typeof v === "object" || dataFields.has(k) ||
        k === "input" && /tool|function/.test(value.type ?? "")) out[k] = data(v, scan);
    else if (textFields.has(k) || k === "input" || k === "messages" || k === "parts") {
      if (v && typeof v === "object" && !Array.isArray(v) && ["output","result","error"].includes(k))
        out[k] = data(v, scan);
      else out[k] = content(v, scan);
    } else if (v && typeof v === "object") out[k] = envelope(v, scan);
  }
  return out;
}

// The wire boundary supports native OpenAI Chat, Responses (including compact),
// and Anthropic Messages. Reject unfamiliar top-level formats.
export function cleanBody(raw) {
  const body = JSON.parse(raw);
  const request = body?.type === "response.create" && body.response ? body.response : body;
  if (!request || !(Array.isArray(request.messages) || Array.isArray(request.input) || typeof request.input === "string"))
    throw new Error("Unsupported model request format");
  const scan = scanner();
  const clean = envelope(body, scan);
  return { raw: scan.count ? JSON.stringify(clean) : raw, count: scan.count };
}

export function cleanSession(event) {
  const scan = scanner();
  for (const field of ["system","messages","tools"]) {
    if (event[field]) event[field] = envelope(event[field], scan);
  }
  return scan.count;
}
