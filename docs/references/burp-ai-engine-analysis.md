# Burp Suite — Burp AI / Agentic Engine

Extracted from `~/BurpSuite/burpsuite.jar` (build 54773) on 2026-11-19.

Contents of this folder:
- `classes/` — 279 full `javap -p -c -constants` bytecode dumps (readable namespaces only, path = FQN)
- `signatures/` — 745 signature-only dumps of the obfuscated `burp.agentic.Z*` classes
- `resources/WebApi/` — web-API docs UI assets (CSS/fonts only; no endpoints)

## 1. The three layers

**Layer 1 — Tool framework (`burp.agentic.tool.*`, readable):**
Annotations + descriptors for declaring agent tools in Java:
`@AiTool`, `AiToolMetadata`, `ToolDescriptor`, `ToolGroup`, `@Description`, `@Hint`,
`@Range`, `@AllowedValues`, `@Default`, `Previewable`/`PreviewProjection`,
`ProgressEmitter`, `RunInterrupt`, `TaskStatus`, `DeterministicTier`.
Argument/result models are generated records per tool in `toolargs/` (111 classes)
and `toolresults/` (53 classes). `burp.agentic.Z*` (745 obfuscated classes) are the
tool implementations and plumbing.

**Layer 2 — MCP transport (`burp.ai.sdk.*`, readable):**
Burp AI runs its agent loop against **PortSwigger's cloud MCP server**:
- `burp.ai.sdk.mcp.transport.AccountScopedMcpSseHub` — streamable MCP over
  SSE (down) + HTTP POST (up), with `claimUrlTemplate` for connection claiming,
  idle timeout, transient + reconnect retry policies, HTTP 409/403
  connection-mismatch handling. Auth headers are supplied by
  `burp.ai.sdk.mcp.auth.BurpAIAuth` / `RequestHeaderProvider`:
  **`Portswigger-Burp-Ai-Token`** (account-scoped AI token) and
  **`Burpai-Engagement-Id`**; sessions carry `burpai_session_id`.
- `burp.ai.sdk.burpai.spec.dto` — wire schema: `BurpAISchema` (with
  `BURPAI_PROTOCOL_VERSION`), `McpEnvelope`, `RequestParams`, `BurpAIHttpHeaders`.
- `burp.ai.sdk.mcp.ConnectionHandoverManager/State`, `HandoverLifecycleEvent`,
  `HandoverTelemetrySink` — connection handover lifecycle (transfer of a live
  agent session between endpoints/instances) with telemetry.
- `ActivationRequest` / `ActivationResult` — entitlement gate for enabling Burp AI
  on the account (ties into the licensing subsystem).
- Server URLs are XOR-encoded in bytecode (no plaintext endpoints in the JAR);
  they resolve at runtime from PortSwigger config.

**Layer 3 — Public extension API (`burp.api.montoya.ai.*`):**
`Ai` + `chat` (`Prompt`, `PromptOptions`, `Message`, `PromptResponse`,
`PromptException`) — lets extensions send prompts through Burp AI.

## 2. The tool catalog (what the agent can do)

`burp.agentic.tool.McpBurpTool` registers ~60 MCP tools. The agent — running
server-side — operates the local Burp instance through them:

- **Target/scope:** `ADD_TO_SCOPE`, `REMOVE_FROM_SCOPE`, `INSPECT_SCOPE`,
  `ADD_TO_SITEMAP`, `LIST_SITEMAP`, `IMPORT_API_DEFINITION`
- **Recon/requests:** `SEND_REQUEST`, `SEND_TO`, `LIST_PROXY_HISTORY`,
  `SEARCH_HTTP_MESSAGES`, `INSPECT_HTTP_MESSAGE`, `COMPARE_HTTP_MESSAGES`
- **Scanning:** `CRAWL`, `CRAWL_AND_AUDIT`, `AUDIT_REQUESTS`,
  `LIST_SCAN_TASKS`, `PAUSE/RESUME_SCAN_TASK`,
  `PAUSE/RESUME/INSPECT_TASK_EXECUTION_ENGINE`
- **Issues:** `LIST_ISSUES`, `LIST_ISSUES_FOR_URL`, `INSPECT_ISSUE`,
  `CREATE_ISSUE`, `EDIT_ISSUE`, `DELETE_ISSUE`, `ADD_ISSUE_EVIDENCE`,
  `VERIFY_ISSUE`, `LIST_ISSUE_DEFINITIONS` (reads the scanner KnowledgeBase)
- **Fuzzing/Intruder:** `FUZZ_REQUEST`, `REGISTER_FUZZ_PAYLOAD_FILE`,
  `LIST_FUZZ_PAYLOADS`, `LIST_FUZZ_RESULTS`, `LIST_BULK_SEND_RESULTS`,
  `CANCEL_BULK_SEND`
- **Collaborator:** `CREATE_COLLABORATOR_PAYLOADS`,
  `POLL_FOR_COLLABORATOR_INTERACTIONS`, `INSPECT_COLLABORATOR_INTERACTION`
- **Config:** `CREATE/EDIT/INSPECT_SCAN_CONFIG`, `CREATE/DELETE/EDIT/LIST_CUSTOM_SCAN_CHECKS`
  (BChecks and Montoya scan checks)
- **Agentic control:** `SPAWN_SUBTASK_AGENT` (sub-agent spawning),
  `LIST_CAPABILITY_GROUPS`, `SEARCH_CAPABILITIES`, `QUERY_MONTOYA_API`
  (calls Burp's own public extension API!), `SUMMARIZE_DATASET`, `SEARCH_DATASET`,
  `INSPECT_SCRIPT_RESULT`
- **Utilities:** `ENCODE_DECODE`, `COMPUTE_HASH`, `DIFF`/`EditOperation`,
  `LIST_ORGANIZER_ENTRIES`, `EDIT_SOURCE_ROWS`
- **Code execution:** `RUN_SKILL_SCRIPT`, `RUN_CUSTOM_SCRIPT`, `UPDATE_SCRIPT` —
  args are `CodeExecutionArgs(skill, resource, parameters, timeoutMs)` with
  `CodeExecutionMeta` delivered files + declared params; results come back via
  `INSPECT_SCRIPT_RESULT`. The bundled `org.mozilla.javascript` (Rhino) package is
  the likely script runtime.

## 3. How it works, end to end (reconstructed)

1. User enables Burp AI → `ActivationRequest`/`ActivationResult` checks account
   entitlement (same account system as licensing).
2. `AccountScopedMcpSseHub` opens an SSE stream to PortSwigger's cloud MCP
   endpoint, authenticated with the account AI token; a connection "claim"
   binds the session (`burpai_session_id`, engagement ID) to this Burp instance.
3. Burp registers its ~60 `McpBurpTool`s (metadata from the `@AiTool`
   annotations → `ToolDescriptor`s). The cloud agent plans and calls these
   tools over MCP; each call executes locally against live Burp state
   (scanner tasks, sitemap, proxy history, Collaborator, issues, configs).
4. Long operations emit progress (`ProgressEmitter`) and can be interrupted
   (`RunInterrupt`); datasets are summarized/searched rather than streamed
   wholesale (`SUMMARIZE_DATASET`, `SEARCH_DATASET`).
5. The agent can decompose work via `SPAWN_SUBTASK_AGENT` and introspect/extend
   itself via `LIST/SEARCH_CAPABILITIES` and `QUERY_MONTOYA_API`.
6. `ConnectionHandover*` moves a live session between transports/instances;
   `HandoverTelemetrySink` reports lifecycle telemetry.

**Security-relevant reading:** anything the cloud agent invokes executes with
Burp's full local authority (it can send requests, spawn scans, edit issues,
run scripts). The token in `Portswigger-Burp-Ai-Token` is the account-scoped
credential for that channel. Treat unexpected tool invocations in that hub as
untrusted input, same as any target content.

## 4. Caveats

- Bytecode (javap) not Java source: jadx does not terminate on this target.
- Layer roles above are anchored in class/interface names and constant pools;
  the 745 obfuscated `burp.agentic.Z*` classes are dumped as signatures only —
  their method bodies are not individually reconstructed.
