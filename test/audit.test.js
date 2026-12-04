import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { marker, scanner } from "../redact.js";

test("audit log stores original lines with source and stage",()=>{
  const dir = mkdtempSync(join(tmpdir(), "redact-audit-"));
  const file = join(dir, "log.jsonl");
  process.env.OPENCODE_REDACT_LOG = file;
  try {
    const secret = "api_" + "key=s3cr3t";
    const scan = scanner({stage: "generate", sessionID: "ses_one"});
    const out = scan.text("first line\nrun " + secret, "tool:shell");
    assert.ok(out.includes("api_" + "key=" + marker));
    const entry = JSON.parse(readFileSync(file, "utf8").trim());
    assert.equal(entry.stage, "generate");
    assert.equal(entry.source, "tool:shell");
    assert.equal(entry.sessionID, "ses_one");
    assert.equal(entry.line, 2);
    assert.ok(entry.text.includes("s3cr3t"));
    assert.equal(statSync(file).mode & 0o777, 0o600);
  } finally {
    delete process.env.OPENCODE_REDACT_LOG;
    rmSync(dir, {recursive: true, force: true});
  }
});
