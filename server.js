import { decode, encode, supportedEncoding } from "./codec.js";
import { cleanBody, cleanSession } from "./payload.js";
import { notices } from "./rpc.js";
import { marker } from "./redact.js";

const failure = () => new Error("Secret redaction failed; model request stopped.");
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

export default {
  id: "opencode2-redact",
  async setup(ctx) {
    const rpc = await ctx.rpc.register(notices, {});
    async function announce(event, counts, stage) {
      for (const [source, count] of Object.entries(counts ?? {})) {
        if (count && source !== "model" && source !== "config")
          await rpc.events.emit("masked", {sessionID:event.sessionID, source, count, stage});
      }
    }
    for (const kind of ["context","title","generate","compaction"]) {
      await ctx.session.hook(kind, async event => {
        try { await announce(event, cleanSession(event, {stage: kind, sessionID: event.sessionID}).counts, kind); }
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
        const clean = cleanBody(text, {stage: "outgoing request", sessionID: event.sessionID});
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
        const clean = cleanBody(event.frame, {stage: "outgoing frame", sessionID: event.sessionID});
        event.frame = clean.raw;
        await announce(event, clean.counts, "outgoing frame");
      } catch { throw failure(); }
    });
    await ctx.tool.hook("execute.before", guardEdit);
  }
};
