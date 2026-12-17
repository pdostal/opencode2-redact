import { notices } from "./rpc.js";
import { marker, scanner } from "./redact.js";

function sourceLabel(data) {
  return data.source === "user" ? "your prompt"
    : data.source === "shell" ? "shell output"
    : data.source === "prompt" ? "system instructions"
    : data.source?.startsWith("tool-input:") ? `${data.source.slice(11)} input`
    : data.source?.startsWith("tool:") ? `${data.source.slice(5)} output`
    : data.source ?? "session context";
}

export function toastMessage(data) {
  const locations = Array.isArray(data.locations) ? data.locations : [];
  const shown = locations.slice(0, 4);
  const more = locations.length - shown.length;
  const where = shown.length ? ` — ${shown.join(", ")}${more > 0 ? ` (+${more} more)` : ""}` : "";
  return `Masked ${data.count} occurrence(s) in ${sourceLabel(data)}${where}.`;
}

function pushPlain(out, chunk, text, style) {
  if (!text) return;
  let cursor = 0;
  while (true) {
    const at = text.indexOf(marker, cursor);
    if (at < 0) {
      out.push({ ...chunk, text: text.slice(cursor) });
      return;
    }
    if (at > cursor) out.push({ ...chunk, text: text.slice(cursor, at) });
    out.push(styleMarker(chunk, marker, style));
    cursor = at + marker.length;
  }
}

function styleMarker(chunk, text, style) {
  return { ...chunk, text, fg: style.fg, attributes: (chunk.attributes ?? 0) | style.attributes };
}

export function paintChunks(chunks, matches, style) {
  const out = [];
  let offset = 0;
  let mi = 0;
  for (const chunk of chunks) {
    const text = typeof chunk?.text === "string" ? chunk.text : "";
    const start = offset;
    const end = start + text.length;
    offset = end;
    while (mi < matches.length && matches[mi].end <= start) mi++;
    let cursor = 0;
    let j = mi;
    while (j < matches.length && matches[j].start < end) {
      const match = matches[j++];
      const overlapStart = Math.max(match.start, start);
      const overlapEnd = Math.min(match.end, end);
      if (overlapEnd <= overlapStart) continue;
      pushPlain(out, chunk, text.slice(cursor, overlapStart - start), style);
      if (match.start >= start && match.start < end) out.push(styleMarker(chunk, marker, style));
      cursor = overlapEnd - start;
    }
    pushPlain(out, chunk, text.slice(cursor), style);
    while (mi < matches.length && matches[mi].end <= end) mi++;
  }
  return out;
}

function paint(content, core) {
  if (!content) return content;
  const chunks = typeof content === "string" ? [{ __isChunk: true, text: content }] : content.chunks;
  if (!Array.isArray(chunks) || chunks.length === 0) return content;
  const full = chunks.map(chunk => typeof chunk?.text === "string" ? chunk.text : "").join("");
  if (!full) return content;
  const matches = scanner().analyze(full).matches;
  if (!matches.length && !full.includes(marker)) return content;
  const style = {
    fg: core.RGBA.fromValues(1, 0.2, 0.35, 1),
    attributes: core.TextAttributes.BOLD | core.TextAttributes.UNDERLINE
  };
  return new core.StyledText(paintChunks(chunks, matches, style));
}

function patchRenderer(ctx, core) {
  const restores = [];
  const scene = ctx.renderer.nativeScene;
  if (scene && typeof scene.setText === "function") {
    const original = scene.setText;
    const patched = function(renderable, content) {
      return original.call(this, renderable, paint(content, core));
    };
    scene.setText = patched;
    restores.push(() => { if (scene.setText === patched) scene.setText = original; });
  }
  const buffer = core.TextBuffer?.prototype;
  if (buffer && typeof buffer.setText === "function" && typeof buffer.setStyledText === "function") {
    const originalText = buffer.setText;
    const originalStyled = buffer.setStyledText;
    const patchedText = function(text) {
      const next = paint(text, core);
      return next instanceof core.StyledText
        ? originalStyled.call(this, next)
        : originalText.call(this, text);
    };
    const patchedStyled = function(styled) {
      return originalStyled.call(this, paint(styled, core));
    };
    buffer.setText = patchedText;
    buffer.setStyledText = patchedStyled;
    restores.push(() => {
      if (buffer.setText === patchedText) buffer.setText = originalText;
      if (buffer.setStyledText === patchedStyled) buffer.setStyledText = originalStyled;
    });
  }
  const table = core.TextTableRenderable?.prototype;
  if (table && typeof table.toStyledText === "function") {
    const original = table.toStyledText;
    const patched = function(content) {
      return paint(original.call(this, content), core);
    };
    table.toStyledText = patched;
    restores.push(() => { if (table.toStyledText === patched) table.toStyledText = original; });
  }
  return () => {
    for (const restore of restores.reverse()) restore();
  };
}

export default {
  id: "opencode2-redact-tui",
  async setup(ctx) {
    const stop = ctx.client.rpc(notices).events.on("masked", ({ data }) => {
      ctx.ui.toast.show({
        sessionID: data.sessionID, title: "Secret redaction",
        message: toastMessage(data),
        ...(data.locations?.length ? { duration: 8000 } : {})
      });
    });
    if (!ctx.renderer?.nativeScene) return stop;
    let restore;
    try {
      const core = await import("@opentui/core");
      restore = patchRenderer(ctx, core);
    } catch { restore = undefined; }
    return () => {
      stop();
      restore?.();
    };
  }
};
