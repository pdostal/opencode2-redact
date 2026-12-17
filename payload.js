import { scanner, sensitiveField } from "./redact.js";

function toolName(value) {
  return value?.name ?? value?.toolName ?? value?.function?.name ?? value?.tool ?? "tool";
}

// Map tool call IDs to names so results can be attributed to their tool.
function callNames(request) {
  const names = new Map();
  const add = (id, name) => { if (id && name) names.set(id, name); };
  const messages = Array.isArray(request.messages) ? request.messages : [];
  const input = Array.isArray(request.input) ? request.input : [];
  for (const m of [...messages, ...input]) {
    if (!m || typeof m !== "object") continue;
    for (const c of Array.isArray(m.content) ? m.content : []) {
      if (c?.type === "tool_use") add(c.id, c.name);
      if (c?.type === "function_call") add(c.call_id, c.name);
    }
    for (const c of Array.isArray(m.tool_calls) ? m.tool_calls : []) add(c?.id, c?.function?.name);
    if (m.type === "function_call") add(m.call_id, m.name);
  }
  return names;
}

function resultSource(value, names) {
  const id = value?.tool_call_id ?? value?.call_id ?? value?.tool_use_id;
  return `tool:${names.get(id) ?? value?.name ?? "tool"}`;
}

function partSource(part, source, names) {
  if (!part || typeof part !== "object") return source;
  if (part.metadata?.source === "shell" || part.type === "shell") return "shell";
  if (part.role === "user" || part.type === "user") return "user";
  if (part.role === "system" || part.role === "developer" || part.type === "system") return "prompt";
  if (part.role === "assistant" || part.type === "assistant") return "model";
  if (part.role === "tool") return resultSource(part, names);
  if (part.type === "tool_result" || part.type === "function_call_output") return resultSource(part, names);
  if (part.type === "tool_use" || part.type === "function_call" || part.type === "tool") return "model";
  return source;
}

// Within tool arguments and returned JSON, keys such as "id" are application data.
function data(value, scan, key = "", source = "model") {
  if (typeof value === "string") return sensitiveField(key) ? scan.mask(value, source) : scan.text(value, source);
  if (Array.isArray(value)) return value.map(item => data(item, scan, "", source));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([k,v]) => [k, data(v, scan, k, source)]));
  }
  return value;
}

function content(value, scan, source = "model", names = new Map()) {
  if (typeof value === "string") {
    if (/^\s*[[{]/.test(value)) {
      let parsed;
      try { parsed = JSON.parse(value); } catch { /* Ordinary text can start with a bracket. */ }
      if (parsed && typeof parsed === "object") {
        const before = scan.count;
        const clean = data(parsed, scan, "", source);
        if (scan.count !== before) return JSON.stringify(clean);
      }
    }
    return scan.text(value, source);
  }
  if (!Array.isArray(value)) return envelope(value, scan, source, names);
  const result = [];
  for (let i = 0; i < value.length; i++) {
    const part = value[i];
    const partOrigin = partSource(part, source, names);
    // Join adjacent plain text fragments for detection across stream boundaries.
    if (part && typeof part.text === "string" && Object.keys(part).every(k => k === "type" || k === "text")) {
      let end = i;
      let combined = part.text;
      while (end+1 < value.length && value[end+1]?.type === part.type &&
             typeof value[end+1]?.text === "string" &&
             Object.keys(value[end+1]).every(k => k === "type" || k === "text") &&
             partSource(value[end+1], source, names) === partOrigin) {
        combined += value[++end].text;
      }
      const clean = content(combined, scan, partOrigin, names);
      if (clean !== combined) result.push({...part, text: clean});
      else result.push(...value.slice(i,end+1));
      i = end;
    } else result.push(envelope(part, scan, partOrigin, names));
  }
  return result;
}

const textFields = new Set(["text","content","instructions","system","prompt","description","output","result","arguments","reasoning_content","thinking","refusal","summary","error","message"]);
const dataFields = new Set(["args","parameters_data","json","input_json","structuredContent"]);
function envelope(value, scan, source = "model", names = new Map()) {
  if (typeof value === "string") return content(value, scan, source, names);
  if (Array.isArray(value)) return content(value, scan, source, names);
  if (!value || typeof value !== "object") return value;
  const out = {...value};
  for (const [k,v] of Object.entries(value)) {
    if (k === "arguments" || dataFields.has(k)) {
      out[k] = typeof v === "string" ? content(v, scan, `tool-input:${toolName(value)}`, names) : data(v, scan, "", `tool-input:${toolName(value)}`);
    } else if (k === "input" && /tool|function/.test(value.type ?? "")) {
      out[k] = data(v, scan, "", `tool-input:${toolName(value)}`);
    } else if (k === "state" && value.type === "tool" && v && typeof v === "object" && !Array.isArray(v)) {
      const name = toolName(value);
      out[k] = Object.fromEntries(Object.entries(v).map(([sk,sv]) => {
        if (sk === "input") return [sk, data(sv, scan, sk, `tool-input:${name}`)];
        if (["content","output","result"].includes(sk)) return [sk, content(sv, scan, `tool:${name}`, names)];
        return [sk, envelope(sv, scan, `tool:${name}`, names)];
      }));
    } else if (k === "parts" && Array.isArray(v)) {
      const origin = value.role === "user" || value.type === "user" ? "user"
        : value.role === "system" || value.type === "system" ? "prompt" : "model";
      out[k] = content(v, scan, origin, names);
    } else if (textFields.has(k) || k === "input" || k === "messages") {
      if (v && typeof v === "object" && !Array.isArray(v) && ["output","result","error"].includes(k))
        out[k] = data(v, scan, "", source);
      else out[k] = content(v, scan, source, names);
    } else if (v && typeof v === "object") out[k] = envelope(v, scan, source, names);
  }
  return out;
}

// The wire boundary supports native OpenAI Chat, Responses (including compact),
// and Anthropic Messages. Reject unfamiliar top-level formats.
export function cleanBody(raw, options = {}) {
  const body = JSON.parse(raw);
  const request = body?.type === "response.create" && body.response ? body.response : body;
  if (!request || !(Array.isArray(request.messages) || Array.isArray(request.input) || typeof request.input === "string"))
    throw new Error("Unsupported model request format");
  const scan = scanner(options);
  const clean = envelope(body, scan, "model", callNames(request));
  return { raw: scan.count ? JSON.stringify(clean) : raw, count: scan.count, counts: scan.counts };
}

export function cleanSession(event, options = {}) {
  const scan = scanner(options);
  for (const field of ["system","messages","tools"]) {
    if (!event[field]) continue;
    const source = field === "system" ? "prompt" : field === "tools" ? "config" : "model";
    event[field] = envelope(event[field], scan, source, new Map());
  }
  return { count: scan.count, counts: scan.counts };
}
