# Security policy

## Supported versions

Only the latest `0.2.x` release is supported.

## What counts as a vulnerability

- A secret that reaches the model-facing request body.
- A credential pattern the scanner misses in normal use.
- A wire format that bypasses the scanner.
- A way to defeat the marker-insert guard.

## Reporting

Report privately through GitHub's **Report a vulnerability** form: repository **Security** tab → **Report a vulnerability**. Do not open a public issue.

This project has a single maintainer. Reports are acknowledged within seven days, followed by a triage decision or a fix timeline. Include the OpenCode version, the plugin version, the request shape, and a minimal reproduction.

## Known limitations

These are expected behaviour, not vulnerabilities:

- New prompts and tool results are stored as `[REDACTED]`; already-stored history and direct `!` shell commands keep original values in the local database and ordinary session exports. The TUI masks detected originals on screen.
- Pattern matching can miss unfamiliar credentials, particularly short unlabeled strings. Some IDs and hashes in free text will match instead.
- Arbitrary shell commands and third-party file-writing tools are outside the marker-insert guard.
- Images, binary attachments, provider-specific opaque content, separate services invoked by tools, and transports that bypass OpenCode's native hooks are outside the tested boundary.
