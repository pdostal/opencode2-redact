import { appendFileSync, chmodSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

function target() {
  const value = process.env.OPENCODE_REDACT_LOG;
  if (!value || value === "0" || value.toLowerCase() === "false") return null;
  if (value === "1" || value.toLowerCase() === "true")
    return join(process.env.XDG_STATE_HOME ?? join(homedir(), ".local", "state"), "opencode", "redact-lines.jsonl");
  return value;
}

export function auditOn() {
  return target() !== null;
}

export function audit(entry) {
  const path = target();
  if (!path) return;
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    chmodSync(path, 0o600);
  } catch { /* The file may not exist yet. */ }
  const line = JSON.stringify({
    ts: new Date().toISOString(),
    ...entry,
    text: String(entry.text ?? "").slice(0, 4096),
  }) + "\n";
  try { appendFileSync(path, line, { mode: 0o600 }); }
  catch { /* Audit must never block redaction. */ }
}
