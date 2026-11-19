# Burp Suite — Active Scan (Audit) Engine

Extracted from `~/BurpSuite/burpsuite.jar` (build 54773, SHA-256 `0d8aa48a904a72ad6ce4c2276f37e6cc0cfdb12d735578c9913a066f489a4818`) on 2026-11-19.

Contents of this folder:
- `classes/` — 393 full `javap -p -c -constants` bytecode dumps, one file per class, path = FQN.
- `resources/BuiltInConfigs/` — all 30 built-in scan-configuration presets (JSON). **This is where "light → deep" lives.**
- `resources/KnowledgeBase/Issues/` — all 380 audit-check definitions (`typeIndex`, `name`, `description`, `remediation`, `webIntro`, `typicalSeverity`, `references`, `vulnerabilityClassifications`).
- `resources/Preferences/` — preference defaults.
- `class-index.tsv` — every audit-marker class ranked by marker count in its constant pool.
- `crawl-indegree.tsv` — classes reached by the 2-hop reference crawl around the audit seeds, ranked by in-degree.

## 1. The "light → deep" ladder — what it actually is

Burp's audit aggressiveness is **not** a single knob in code. It is a combination of
four scan-type flags plus optimization settings, all driven by JSON configuration:

```json
"scanner": {
  "issues_reported": {
    "scan_type_passive":        true,   // passive checks only
    "scan_type_light_active":   true,   // <-- "light" active
    "scan_type_medium_active":  false,  // <-- "medium" active
    "scan_type_intrusive_active": false,// <-- full intrusive ("deep")
    "select_individual_issues": false,
    "selected_issues": []
  }
}
```

Built-in presets that exercise the ladder (in `resources/BuiltInConfigs/`):

| Preset | Passive | Light | Medium | Intrusive |
|---|---|---|---|---|
| `Audit checks - passive.json` | ✔ | ✘ | ✘ | ✘ |
| `Audit checks - light active.json` | ✔ | ✔ | ✘ | ✘ |
| `Audit checks - medium active.json` | ✔ | ✘ | ✔ | ✘ |
| (full audit) | ✔ | ✔ | ✔ | ✔ |

On top of that, "how deep per request" is tuned by `Audit coverage - thorough.json`
and `Audit coverage - maximum.json`:

- `audit_optimization`: `scan_speed` (incl. `thorough`), `scan_accuracy`
  (`minimise_false_negatives`), `skip_ineffective_checks`, `consolidate_passive_issues`,
  `follow_redirections`, `maintain_session`
- `insertion_point_types` — 8 toggles (body params, cookies, entire body, HTTP
  headers, param name, URL params, URL path filename, URL path folders)
- `frequently_occurring_insertion_points` — the "quick scan" subset used at
  lower coverage
- `misc_insertion_point_options`: `max_insertion_points_per_base_request: 999`,
  `use_nested_insertion_points`, `create_insertion_points_for_all_array_elements`
- `modifying_parameter_locations` — location swapping (body↔cookie↔url)
- `javascript_analysis` — static + dynamic JS analysis budgets (seconds per item)
- `error_handling` — consecutive `audit_check` / `insertion_point` failure
  thresholds, pause-task thresholds

End-to-end presets combine crawl + audit: `Crawl and Audit - Lightweight /
Fast / Balanced / Deep / CICD Optimized.json` (Deep is the default).

The config schema keys (`scan_type_light_active`, `audit_optimization`, …) are
XOR-encoded in the bytecode — plaintext search finds only the JSON resources.
The parser/model classes for this schema are among the crawled `burp.Z*` classes.

## 2. The audit model (readable API surface)

Everything under `classes/burp/api/montoya/scanner/`:

- Tasking: `Scanner`, `ScanTask`, `Crawl`, `Audit`, `CrawlAndAudit`,
  `AuditConfiguration`, `ScanConfiguration`, `BuiltInAuditConfiguration`
- Checks: `ScanCheck` → `ActiveScanCheck` (`checkName()`,
  `doActiveCheck(baseRequestResponse, AuditInsertionPoint, http)` → `AuditResult`,
  optional `consolidateIssues(newIssue, existingIssue)` → `ConsolidationAction`) and
  `PassiveScanCheck`; granularity via `ScanCheckType`: `PER_HOST`, `PER_REQUEST`,
  `PER_INSERTION_POINT`
- Insertion points: `AuditInsertionPoint`, `AuditInsertionPointProvider`,
  `AuditInsertionPointType` — **17 types**: `PARAM_URL, PARAM_BODY, PARAM_COOKIE,
  PARAM_XML, PARAM_XML_ATTR, PARAM_MULTIPART_ATTR, PARAM_JSON, PARAM_AMF, HEADER,
  PARAM_NAME_URL, PARAM_NAME_BODY, ENTIRE_BODY, URL_PATH_FILENAME, URL_PATH_FOLDER,
  USER_PROVIDED, EXTENSION_PROVIDED, UNKNOWN`
- Issues: `AuditIssue` (definition, background, detail, remediation, `HttpService`,
  `AuditIssueSeverity` = `HIGH/MEDIUM/LOW/INFORMATION/FALSE_POSITIVE`,
  `AuditIssueConfidence` = `CERTAIN/FIRM/TENTATIVE`, request/response evidence,
  **Collaborator `Interaction` list**), `AuditIssueDefinition`, `AuditIssueHandler`,
  `AuditResult`
- Custom checks: `BChecks` / `BCheckImportResult`
- Legacy bridge: `burp.IScannerCheck`, `IScannerInsertionPoint`,
  `IScannerInsertionPointProvider`, `IScannerListener`, `IScanIssue`, `IScanQueueItem`

## 3. Identified engine classes (obfuscated core)

`burp.*` internals are ProGuard-renamed; roles below are inferred from
signatures/interfaces/constant pools (see the per-class dumps in `classes/`):

| Class | Evidence | Role (inferred) |
|---|---|---|
| `burp.Z_pn` | `implements IBurpExtenderCallbacks`, holds `MontoyaApi` + registries | legacy↔Montoya bridge facade handed to extensions |
| `burp.Zqob` | `implements AuditIssue` | audit issue model (definition, severity, confidence, evidence, Collaborator interactions) |
| `burp.Zyga`, `burp.Ztps`, `burp.Zu5s`, `burp.Zjs_`, `burp.Z_py`, `burp.Za_t`, `burp.Zy3t` | highest audit-marker counts | audit issue/check support layer (models, persistence, reporting) |
| `burp.Zlat` | static `Zg()` singleton; `Map<Ziq0, Zch>`; drives `Zlvq` | scan task/session service locator (highest in-degree in the crawl) |
| `burp.Zlvq` | `extends Closeable`, keyed `Zb(Zzo9<T>)` lookup | scoped service/session handle (task lifecycle) |
| `burp.Zru5` | self-typed generic interface + `ZI(...)` factory returning `Zyy9` | audit task/item abstraction |
| `burp.Zwlt` | request-shaping methods returning `Zl_y` | audit request builder for check payloads |
| `burp.Zmk` | `IHttpService→HttpService`, `IHttpRequestResponse→HttpRequestResponse` | legacy↔Montoya type conversion |
| `net.portswigger.infiltrator.*` (37) | named package | scanner support infrastructure |
| `net.portswigger.crawlgraph.*` (46) | named package | crawl/site-map graph model |
| `net.portswigger.funnel.*` (14) | named package | exception funneling incl. remote reporting of scan errors |

The check *implementations* themselves live inside the ~20k-class obfuscated
`burp.Z*` mass; each crawled class is dumped in `classes/`. The per-check data
(the 380 issue definitions incl. `typicalSeverity`) is plaintext in
`resources/KnowledgeBase/Issues/`.

## 4. How a scan runs (reconstructed pipeline)

1. A `CrawlAndAudit`/`Audit` task is created (API or UI) with a merged
   `ScanConfiguration` (built-ins from `BuiltInConfigs/` + user overrides).
2. The crawler (crawl-graph driven) produces candidate requests.
3. For each audited item, insertion points are derived per
   `insertion_point_types` (bounded by `max_insertion_points_per_base_request`,
   optionally nested / per-array-element), possibly swapped across locations
   (`modifying_parameter_locations`).
4. For each insertion point, the check set selected by the scan-type flags
   (passive / light / medium / intrusive) runs — `ActiveScanCheck.doCheck`
   contract for extensions, obfuscated internals for Burp's own checks —
   with `ScanCheckType` controlling whether a check sees host/request/insertion-point scope.
5. Results become `AuditIssue`s (severity, confidence, evidence, Collaborator
   interactions); duplicates are merged via `consolidateIssues`;
   `audit_optimization.skip_ineffective_checks` prunes checks that prove useless.
6. Failures funnel through `net.portswigger.funnel` (local report or remote
   telemetry), honoring the `error_handling` thresholds.

## 5. Caveats

- Bytecode was recovered with `javap` (JDK 21) because jadx source decompilation
  does not terminate on this target (pathological obfuscation). Method bodies are
  bytecode, not Java source.
- Obfuscated-name roles are inferred, not confirmed; treat the table in §3 as
  strong hypotheses anchored in interface implementations and marker counts.
