# opencode2-redact

[![npm](https://img.shields.io/npm/v/opencode2-redact)](https://www.npmjs.com/package/opencode2-redact)

One-way secret masking for OpenCode 2. Prompts and tool results are substituted with `[REDACTED]` before they are stored, so the model and every client see the marker in chat history. Already-stored history and direct `!` shell commands are not rewritten; the TUI masks detected originals on screen. A session-scoped TUI notice reports the number of occurrences and file/line locations when available. History replay and model output can still trigger scans. The plugin keeps no secret dictionary, reversal table, or log file. TUI notices are emitted per source and only for external input: prompts, shell commands, tool results, and tool arguments. Model text and reasoning are masked silently.

## Install

```sh
opencode plugin add opencode2-redact
```

Install the package with the CLI, or add the bare name to the global `plugins` array in `~/.config/opencode/opencode.jsonc` yourself:

```jsonc
{
  "plugins": ["opencode2-redact"]
}
```

Add the same entry to `opencode.jsonc` or `.opencode/opencode.jsonc` in a project to enable the plugin for that project only.

One entry is enough: the server part loads from `.` and the TUI part from `./tui`, so no `cli.json` entry is needed. A bare name stays on the version it installed; `opencode plugin update` moves it, and `opencode2-redact@0.2.6` pins an exact version.

Restart OpenCode and its background service after installation or upgrade. The package is plain JavaScript with no npm dependencies and no build step. Use the TUI to see notices. For a quick check, send a chat message with a fake credential assignment in a fresh chat; the stored prompt shows `[REDACTED]` and the notice reports the match and line.

## Hooks

`npm run hooks` points `core.hooksPath` at `.githooks`, which runs [gitleaks](https://github.com/gitleaks/gitleaks) before every commit (staged content) and every push (commits not yet on the remote). Both hooks fail open when gitleaks is absent, so install it first: `brew install gitleaks` or the release tarball. `.gitleaks.toml` allowlists `test/` because the fixtures hold deliberately fake credentials. The same scan runs in CI on every push and pull request.

## Coverage

- The content scanner handles literal credential assignments, JSON credentials, Basic/Bearer tokens, common vendor tokens, JWTs, private keys, certificates, certificate signing requests, SSH public keys, and PGP armored keys. It decodes base64 candidates: benign text and GitHub node IDs (legacy base64 and prefixed GraphQL forms) are kept, while encoded credentials, non-printable blobs, and high-entropy tokens are masked. Unlabeled opaque tokens are classified by letter/digit interleaving and case changes, skipping structured identifiers, compact and ISO timestamps, UUIDs, URL path fragments, file stems in paths, 7-12-char short git refs, 40/64-char full git hashes, identifiers with git-ref suffixes, camelCase identifiers (including digit-bearing ones), and word-like version/product names. Standalone 16+ digit numbers and other long hex strings still match.
- Database URLs retain username, host and path when the password is masked. Literal variable references such as `${MY_KEY}` are preserved. For truncated armored blocks the scanner resumes at the first ordinary line. It recognizes numbered lines produced by OpenCode's read tool.
- Server hooks scan primary context, title, compaction, and transient session generation. The native HTTP and WebSocket send hooks scan the assembled request again, including content rebuilt after compaction. HTTP headers and protocol IDs are preserved. Scanning failures throw a generic error before dispatch.
- The wire scanner targets plain JSON OpenAI-compatible Chat, Responses, and Anthropic Messages request shapes. Unknown request envelopes and unsupported content encodings stop the request; gzip and deflate bodies are decoded and re-encoded around scanning. Runtime coverage was verified on native OpenAI-compatible HTTP with OpenCode 2.4.4. WebSocket frame transformation is covered by unit tests. Images, binary attachments, provider-specific opaque content, separate services invoked by tools, and transports bypassing OpenCode's native hooks are outside the tested boundary.
- Structured `edit`, `write`, and `apply_patch` calls that insert the literal marker are rejected. This conservative check also rejects intentional additions of that literal. Narrow edits elsewhere in the file work. Arbitrary shell commands and third-party file-writing tools are outside this guard.
- New prompts and tool results are stored with `[REDACTED]` instead of the original values, including the model-facing copy. Already-stored history and direct `!` shell commands are not rewritten; the TUI masks detected originals on screen. Assistant text and reasoning are masked on model requests, but a model that already knew a matching value could still echo it locally. Pattern matching can miss unfamiliar credentials, particularly short unlabeled strings.

## Verify

```sh
npm test
OPENCODE=/absolute/path/to/opencode python3 test/opencode-smoke.py
```

The integration test uses temporary directories and a loopback mock model. It checks the actual request bodies for the chat, title and tool continuations, the provider authentication header, a session export, and a rejected write to a real fixture.
