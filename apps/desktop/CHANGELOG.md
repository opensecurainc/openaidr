# OpenAIDR desktop changelog

Notes for published versions are attached to each
[GitHub release](https://github.com/opensecurainc/openaidr/releases) as
`release-notes.md`. After a release is published, remove its entries from
`Unreleased`.

## Unreleased

- Usage estimates account for recorded Codex speed tiers and dated model prices. If the pricing service returns HTTP 401, the sensor checks the public LiteLLM price file on GitHub.
- The desktop updater no longer includes an unused ZIP library on Windows and macOS.
- The bundled OpenCode plugin now tracks usage and checks tool calls on both OpenCode 1.x and 2.x.
- OpenAIDR masks passwords, session keys, and app keys in tool inputs and raw records while keeping the surrounding evidence.
