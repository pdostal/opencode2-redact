import { decode, encode, supportedEncoding } from "./codec.js";
import { cleanBody, cleanSession } from "./payload.js";
import { notices } from "./rpc.js";
import { marker, scanner, sensitiveField } from "./redact.js";

const failure = () => new Error("Secret redaction failed; model request stopped.");
const promptFailure = () => new Error("Secret redaction failed; prompt stopped.");
const toolFailure = () => new Error("Secret redaction failed; tool result stopped.");

export function guardEdit({tool, input}) {
  if (!input) return;
  let added;
  if (tool === "edit") added = input.newString;
  if (tool === "write") added = input.content;
  if (tool === "apply_patch" || tool === "patch") {
    const patch = typeof input === "string" ? input : input.patchText ?? input.patch ?? input.input;
    if (typeof patch !== "string") throw new Error("Cannot inspect patch. Retry with a narrower edit.");
    added = patch.split("\n").filter(line => line.startsWith("+")).join("\n");
  }
  if (typeof added === "string" && added.includes(marker))
    throw new Error("Write would insert [REDACTED]. Retry with a narrower edit that preserves the original value.");
}

function mapOffset(offset, matches) {
  let delta = 0;
  for (const match of matches) {
    if (offset <= match.start) break;
    if (offset >= match.end) {
      delta += marker.length - (match.end - match.start);
      continue;
    }
    return null;
  }
  return offset + delta;
}

function adjustMentions(prompt, matches) {
  for (const field of ["files", "agents", "skills"]) {
    for (const item of prompt[field] ?? []) {
      const mention = item?.mention;
      if (!mention) continue;
      const start = mapOffset(mention.start, matches);
      const end = mapOffset(mention.end, matches);
      if (start === null || end === null || end <= start) delete item.mention;
      else if (typeof mention.text === "string" && prompt.text.slice(start, end) !== mention.text) delete item.mention;
      else {
        mention.start = start;
        mention.end = end;
      }
    }
  }
}

function formatLocations(matches, path, lineMapper) {
  const locations = [];
  for (const match of matches) {
    const line = lineMapper ? lineMapper(match.line) : match.line;
    locations.push(path ? `${path}:${line}` : `line ${line}`);
  }
  return [...new Set(locations)];
}

function readLineMapper(text, input) {
  const lines = text.split("\n");
  return matchLine => {
    const numbered = /^\s*(\d+)[:|]\s?/.exec(lines[matchLine - 1] ?? "");
    if (numbered) return Number(numbered[1]);
    const offset = Number.isInteger(input?.offset) && input.offset > 0 ? input.offset : 1;
    return matchLine + offset - 1;
  };
}

function toolPath(input) {
  if (!input || typeof input !== "object") return;
  for (const key of ["path", "filePath", "file_path"])
    if (typeof input[key] === "string") return input[key];
}

function cleanData(value, scan, source, key = "") {
  if (typeof value === "string") {
    const before = scan.count;
    const clean = sensitiveField(key) ? scan.mask(value, source) : scan.text(value, source);
    return scan.count === before ? value : clean;
  }
  if (Array.isArray(value)) {
    let changed = false;
    const clean = value.map(item => {
      const next = cleanData(item, scan, source);
      if (next !== item) changed = true;
      return next;
    });
    return changed ? clean : value;
  }
  if (value && typeof value === "object") {
    let changed = false;
    const clean = Object.fromEntries(Object.entries(value).map(([k, v]) => {
      const next = cleanData(v, scan, source, k);
      if (next !== v) changed = true;
      return [k, next];
    }));
    return changed ? clean : value;
  }
  return value;
}

export default {
  id: "opencode2-redact",
  async setup(ctx) {
    const rpc = await ctx.rpc.register(notices, {});
    async function announce(event, counts, stage, locations = {}) {
      for (const [source, count] of Object.entries(counts ?? {})) {
        if (count && source !== "model" && source !== "config") {
          const details = locations[source]?.slice(0, 10);
          await rpc.events.emit("masked", {
            sessionID: event.sessionID, source, count, stage,
            ...(details?.length ? { locations: details } : {})
          });
        }
      }
    }
    await ctx.session.hook("prompt", async event => {
      try {
        const scan = scanner();
        const before = event.prompt.text ?? "";
        const analyzed = scan.analyze(before, "user");
        if (!analyzed.matches.length) return;
        event.prompt.text = analyzed.text;
        adjustMentions(event.prompt, analyzed.matches);
        await announce(event, scan.counts, "prompt", { user: formatLocations(analyzed.matches) });
      } catch { throw promptFailure(); }
    });
    await ctx.tool.hook("execute.after", async event => {
      try {
        const scan = scanner();
        const source = `tool:${event.tool}`;
        const path = toolPath(event.input);
        const locations = [];
        let changed = false;
        if (event.status === "completed") {
          const result = event.result;
          const next = { ...result };
          if (typeof result.content === "string") {
            const analyzed = scan.analyze(result.content, source);
            if (analyzed.matches.length) {
              next.content = analyzed.text;
              changed = true;
              locations.push(...formatLocations(analyzed.matches, event.tool === "read" ? path : undefined,
                event.tool === "read" ? readLineMapper(result.content, event.input) : undefined));
            }
          } else if (Array.isArray(result.content)) {
            let contentChanged = false;
            const content = result.content.map(item => {
              if (item?.type !== "text" || typeof item.text !== "string") return item;
              const analyzed = scan.analyze(item.text, source);
              if (!analyzed.matches.length) return item;
              contentChanged = true;
              locations.push(...formatLocations(analyzed.matches, event.tool === "read" ? path : undefined,
                event.tool === "read" ? readLineMapper(item.text, event.input) : undefined));
              return { ...item, text: analyzed.text };
            });
            if (contentChanged) {
              next.content = content;
              changed = true;
            }
          }
          if (result.output !== undefined) {
            const output = cleanData(result.output, scan, source);
            if (output !== result.output) {
              next.output = output;
              changed = true;
            }
          }
          if (result.metadata !== undefined) {
            const metadata = cleanData(result.metadata, scan, source);
            if (metadata !== result.metadata) {
              next.metadata = metadata;
              changed = true;
            }
          }
          if (changed) event.result = next;
        } else if (event.error && typeof event.error === "object") {
          const error = event.error;
          const next = { ...error };
          let errorChanged = false;
          if (typeof error.message === "string") {
            const analyzed = scan.analyze(error.message, source);
            if (analyzed.matches.length) {
              next.message = analyzed.text;
              errorChanged = true;
              locations.push(...formatLocations(analyzed.matches));
            }
          }
          if (error.metadata !== undefined) {
            const metadata = cleanData(error.metadata, scan, source);
            if (metadata !== error.metadata) {
              next.metadata = metadata;
              errorChanged = true;
            }
          }
          if (errorChanged) event.error = next;
        }
        if (scan.count) await announce(event, scan.counts, "tool", { [source]: locations });
      } catch { throw toolFailure(); }
    });
    for (const kind of ["context","title","generate","compaction"]) {
      await ctx.session.hook(kind, async event => {
        try { await announce(event, cleanSession(event).counts, kind); }
        catch { throw failure(); }
      });
    }
    await ctx.session.hook("http.request", async event => {
      try {
        const req = event.request;
        if (!req.body && ["GET","HEAD"].includes(req.method)) return;
        const encoding = req.headers.get("content-encoding") ?? "identity";
        if (!/application\/(?:[\w.+-]+\+)?json\b/i.test(req.headers.get("content-type") ?? "") ||
            !supportedEncoding(encoding)) throw failure();
        const text = decode(Buffer.from(await req.clone().arrayBuffer()), encoding).toString("utf8");
        const clean = cleanBody(text);
        if (clean.count) {
          const headers = new Headers(req.headers);
          headers.delete("content-length");
          event.request = new Request(req, {body:encode(clean.raw, encoding), headers});
          await announce(event, clean.counts, "outgoing request");
        }
      } catch { throw failure(); }
    });
    await ctx.session.hook("experimental.ws.send", async event => {
      try {
        const clean = cleanBody(event.frame);
        event.frame = clean.raw;
        await announce(event, clean.counts, "outgoing frame");
      } catch { throw failure(); }
    });
    await ctx.tool.hook("execute.before", guardEdit);
  }
};
