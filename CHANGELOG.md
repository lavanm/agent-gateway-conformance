# Changelog

## [0.1.0] - 2026-12-14

### Added

- 15 conformance checks for MCP and A2A gateways: authentication (missing, malformed, alg:none, tampered, wrong-audience tokens, Bearer challenge), authorization (scope, duplicate-key smuggling, batch smuggling), body size, unauthenticated event stream, A2A agent-card secrets, rate limiting and spoofed-IP evasion, stack-trace leaks.
- Text, JSON, and JUnit reports; severity-gated exit codes.
- GitHub Action.
- Self-validation against a hardened and a deliberately vulnerable gateway, for MCP and A2A.
- Agent skill.
