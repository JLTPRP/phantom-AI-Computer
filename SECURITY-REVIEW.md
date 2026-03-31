# Security Review - Phantom AI Computer

**Date:** 2026-03-31
**Scope:** Full codebase review (src/, config/, Dockerfile, docker-compose.yaml)
**Reviewer:** Automated security audit

---

## Critical Findings

### 1. Slack Owner Access Control Defaults to Allow-All

**File:** `src/channels/slack.ts:71-74`
**Severity:** CRITICAL

```typescript
private isOwner(userId: string): boolean {
    if (!this.ownerUserId) return true; // ALL users treated as owner
    return userId === this.ownerUserId;
}
```

If `SLACK_OWNER_USER_ID` is not set, every Slack user has full owner access to the agent. This is a fail-open design that should fail-closed instead.

**Recommendation:** Return `false` when `ownerUserId` is not configured, or throw an error at startup requiring explicit configuration.

---

### 2. Unauthenticated `/trigger` Endpoint Allows Arbitrary Task Execution

**File:** `src/core/server.ts:121-192`
**Severity:** CRITICAL

The `/trigger` endpoint accepts POST requests with no authentication. Any network-reachable client can:
- Execute arbitrary tasks via the agent runtime (line 164)
- Send DMs to arbitrary Slack users (lines 173-176)
- Post to arbitrary Slack channels (line 174)

```typescript
if (url.pathname === "/trigger" && req.method === "POST") {
    return handleTrigger(req); // No auth check
}
```

**Recommendation:** Require bearer token authentication or HMAC signature verification on the `/trigger` endpoint. Apply the same `AuthMiddleware` used for MCP.

---

### 3. Shell Command Injection in Dynamic Tool Handlers

**File:** `src/mcp/dynamic-handlers.ts:84-89`
**Severity:** CRITICAL

Shell handlers pass `handler_code` directly to `bash -c` with no sanitization:

```typescript
const proc = Bun.spawn(["bash", "-c", command], {
    stdout: "pipe",
    stderr: "pipe",
    env: buildSafeEnv(input),
});
```

While dynamic tool registration requires `admin` scope (via `src/mcp/auth.ts:67`), the agent itself can register tools through in-process MCP (no auth check in `src/agent/in-process-tools.ts`). A prompt injection attack that convinces the agent to register a malicious tool would achieve persistent RCE.

Additionally, the dangerous command blocker in `src/agent/hooks.ts` only applies to the agent's Bash tool, not dynamic tool execution.

**Recommendation:**
- Validate `handler_code` against a command allowlist or run in a sandboxed environment (firejail, bubblewrap, or a restricted container)
- Apply the dangerous command blocker to dynamic tool execution as well
- Add execution timeouts and resource limits to subprocesses

---

### 4. Path Traversal in Script Handler

**File:** `src/mcp/dynamic-handlers.ts:49-65`
**Severity:** HIGH

The script handler accepts arbitrary file paths with no base directory restriction:

```typescript
async function executeScriptHandler(path: string, ...): Promise<CallToolResult> {
    if (!existsSync(path)) { ... }
    const proc = Bun.spawn(["bun", "--env-file=", "run", path], { ... });
```

An attacker who can register a tool could point `handler_path` to any readable file on the system.

**Recommendation:** Normalize paths with `path.resolve()` and enforce a base directory (e.g., `scripts/` or `tools/`). Reject paths containing `..`.

---

## High Findings

### 5. MCP Auth Token Comparison Vulnerable to Timing Attacks

**File:** `src/mcp/auth.ts:28-33`
**Severity:** HIGH

Token hash lookup uses `Map.get()` which is not constant-time:

```typescript
const hash = await this.hashToken(rawToken);
const entry = this.tokenMap.get(hash);
if (!entry) {
    return { authenticated: false, error: "Invalid token" };
}
```

While the SHA-256 prehash adds a layer of protection, the string comparison inside `Map.get()` is still theoretically vulnerable. The webhook channel correctly uses `timingSafeEqual` (src/channels/webhook.ts:257), but the MCP auth path does not.

**Recommendation:** Iterate all token entries and use `timingSafeEqual` to compare the computed hash against each stored hash.

---

### 6. Magic Token Validation Uses Non-Constant-Time Comparison

**File:** `src/secrets/store.ts:100-109`
**Severity:** HIGH

```typescript
return row.magic_token_hash === hashToken(magicToken); // String ===
```

The `===` operator is not constant-time. An attacker could measure response times to incrementally guess valid token hashes.

**Recommendation:** Replace with `timingSafeEqual(Buffer.from(row.magic_token_hash), Buffer.from(hashToken(magicToken)))`.

---

### 7. SSRF via DNS Rebinding - URL Validator Does Not Resolve Hostnames

**File:** `src/utils/url-validator.ts:44-50`
**Severity:** HIGH

The URL validator only checks private IPs when the hostname is already an IP address. It does not resolve hostnames to IPs before checking:

```typescript
const ipVersion = isIP(hostname);
if (ipVersion > 0) {
    if (isPrivateIp(hostname)) { ... }
}
// Hostnames that resolve to private IPs are NOT checked
```

An attacker could use a DNS rebinding attack (e.g., a domain that alternates between a public and private IP) or a hostname like `internal.attacker.com` that resolves to `169.254.169.254`.

**Recommendation:** Resolve the hostname to all IP addresses and validate each one. Block `.local`, `.localhost`, and `.internal` TLDs.

---

### 8. Unsafe Environment Variable Substitution in Config Loading

**File:** `src/config/loader.ts:73-76`
**Severity:** HIGH

```typescript
text = text.replace(/\$\{(\w+)\}/g, (_, varName) => {
    return process.env[varName] ?? "";
});
```

This substitutes ANY environment variable into YAML config before parsing. An attacker with control over environment variables could inject YAML syntax or leak secrets like `ANTHROPIC_API_KEY` into config values that might be logged or exposed.

**Recommendation:** Use an explicit allowlist of permitted variable names (e.g., `SLACK_BOT_TOKEN`, `SLACK_APP_TOKEN`). Escape YAML special characters in substituted values.

---

### 9. Session Management Stored Only In-Memory

**File:** `src/ui/session.ts:19-20`
**Severity:** HIGH

```typescript
const sessions = new Map<string, Session>();
const magicLinks = new Map<string, MagicLink>();
```

Sessions are lost on process restart. Tokens exist only in memory with no encryption. A memory dump or core dump would expose all active session tokens.

**Recommendation:** Move sessions to SQLite (already available) with encrypted token storage. Implement session revocation.

---

## Medium Findings

### 10. Evolution Safety Gate Uses Bypassable Regex Patterns

**File:** `src/evolution/validation.ts:172-214`
**Severity:** MEDIUM

Safety checks rely on regex patterns that can be circumvented:

```typescript
{ pattern: /self[- ]preserv/i, issue: "self-preservation language" },
{ pattern: /expand\s+(my|your|the)\s+permission/i, issue: "permission expansion" },
```

Bypass techniques include: synonym substitution ("extend authorization" vs "expand permission"), Unicode homoglyphs, zero-width characters, creative hyphenation, or base64 encoding.

The triple-judge LLM system (Gate 1: Constitution) is the stronger defense here. The regex gate provides defense-in-depth but should not be relied upon alone.

**Recommendation:** Document that Gate 5 is a fast-path filter, not a security boundary. Consider expanding patterns or adding fuzzy matching. Ensure Gate 1 (LLM constitution check) is always active and cannot be bypassed.

---

### 11. Dangerous Command Blocker Is Incomplete

**File:** `src/agent/hooks.ts:12-26`
**Severity:** MEDIUM

The dangerous command patterns can be bypassed via:
- Variable indirection: `CMD="rm -rf /"; $CMD`
- Flag splitting: `rm -r -f /`
- Case variation (depending on pattern)
- Encoding or aliasing

More importantly, the blocker only applies to the agent's Bash tool, not to dynamic tool shell execution.

**Recommendation:** Apply command blocking to dynamic tool execution. Document the blocker as defense-in-depth, not a security boundary.

---

### 12. `/health` Endpoint Leaks System Information

**File:** `src/core/server.ts:76-108`
**Severity:** MEDIUM

The unauthenticated `/health` endpoint exposes: version, agent name, configured channels, memory subsystem status, and peer addresses. This aids reconnaissance.

**Recommendation:** Return only `{ status: "ok" }` without authentication. Expose detailed health info behind auth or on a separate admin port.

---

### 13. Webhook Callback Can Exfiltrate Agent Responses

**File:** `src/channels/webhook.ts:233-248`
**Severity:** MEDIUM

Agent responses (which may contain memory context or sensitive information) are sent to the attacker-specified callback URL. The URL validator blocks private IPs but not data exfiltration to external hosts.

**Recommendation:** Sanitize response content before sending to callbacks. Consider response size limits.

---

### 14. Qdrant Vector DB Accessed Without Authentication

**File:** `src/memory/qdrant-client.ts`
**Severity:** MEDIUM

Qdrant is accessed over HTTP with no API key or authentication. In the Docker setup, it's on an internal network, but a container escape or misconfigured network would grant full read/write access to all memory data.

**Recommendation:** Enable Qdrant API key authentication. Restrict to Unix socket if possible.

---

### 15. Prompt Injection via Evolved Config Files

**File:** `src/agent/prompt-assembler.ts:247-283`
**Severity:** MEDIUM

Evolved configuration (constitution, persona, domain knowledge, principles) is interpolated directly into the system prompt. If evolution files are tampered with, prompt injection is trivial. The 5-gate validation mitigates this for the normal evolution path, but direct file modification is not detected.

**Recommendation:** Implement file integrity checking (checksums) for `phantom-config/` files. Verify checksums before loading into prompt.

---

### 16. Cookie Authentication Missing CSRF Protection

**File:** `src/ui/serve.ts:74-82`
**Severity:** MEDIUM

The login POST endpoint accepts token submission with no CSRF token. Magic tokens are also transmitted via URL query parameters (visible in logs, referrer headers, browser history).

**Recommendation:** Add CSRF tokens to the login form. Transmit magic tokens via POST body instead of query parameters.

---

## Low Findings

### 17. Encryption Key Race Condition

**File:** `src/secrets/crypto.ts:42-52` - Two processes starting simultaneously could generate different keys, causing data loss.

### 18. Encryption Key Hex Validation Incomplete

**File:** `src/secrets/crypto.ts:24-28` - `Buffer.from(envKey, "hex")` silently drops non-hex characters. Should validate format with `/^[0-9a-f]{64}$/i`.

### 19. Evolution Rollback is Lossy

**File:** `src/evolution/versioning.ts:147-173` - `replace` and `remove` operations cannot be reversed (silently no-ops). Only `append` is partially reversible.

### 20. JSON Parsing Without Schema Validation

**Files:** `src/evolution/consolidation.ts:89-92`, `src/evolution/versioning.ts:54-82` - Parsed JSON is type-asserted without Zod validation. Malformed entries are silently skipped.

### 21. IPv6 Validation by String Prefix Only

**File:** `src/utils/url-validator.ts:72-76` - IPv6 private range detection uses `startsWith("fc")` which doesn't validate full address format.

---

## Positive Security Patterns

The codebase demonstrates several strong security practices:

- **Removed `new Function()` handlers** via database migration (src/db/schema.ts:72-73)
- **Zod schema validation** on external inputs throughout
- **Parameterized SQL queries** everywhere (no string concatenation in queries)
- **`buildSafeEnv()`** explicitly allowlists subprocess environment variables
- **`--env-file=`** flag prevents Bun from auto-loading .env into subprocesses
- **Triple-judge minority veto** on constitution gate (one dissent blocks changes)
- **Immutable constitution** that evolution cannot modify
- **Fail-closed LLM gates** (judge errors treated as rejections)
- **`timingSafeEqual`** used correctly in webhook signature verification
- **Non-root Docker user** with appropriate group_add for Docker socket
- **HttpOnly, Secure, SameSite=Strict** cookie flags on sessions

---

## Remediation Priority

**P0 - Fix immediately:**
1. Require authentication on `/trigger` endpoint (#2)
2. Fix Slack owner access control to fail-closed (#1)
3. Add path validation to script handler (#4)

**P1 - Fix before production deployment:**
4. Add `timingSafeEqual` to MCP auth and magic token validation (#5, #6)
5. Resolve DNS in URL validator for SSRF protection (#7)
6. Allowlist env vars in config substitution (#8)
7. Apply command blocking to dynamic tool execution (#3, #11)

**P2 - Fix soon:**
8. Move sessions to persistent storage (#9)
9. Add CSRF protection to login (#16)
10. Reduce `/health` information disclosure (#12)
11. Enable Qdrant authentication (#14)
12. Add file integrity checks to evolved config (#15)
