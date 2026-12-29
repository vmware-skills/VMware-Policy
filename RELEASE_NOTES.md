## Unreleased — local deployment preflight

- Add a closed version-1 local manifest, typed security report and deployment-check
  CLI. Distinguish declared configuration, in-process capture and unverified
  historical file observations; audit checks read metadata only. See
  [English](docs/deployment-check.md) / [中文](docs/deployment-check-CN.md).
- 新增封闭 version-1 本地 manifest、分项报告与 deployment-check CLI，区分配置声明、进程捕获和
  文件历史观察；普通审计检查仅 metadata，当前状态与可写性 unknown。

## v1.26.1 (2026-12-23) — Windows token-management serialization

- Serialize cooperating Windows threads/processes over legacy/v2 create, revoke, role changes and migration. Region acquisition uses a10-second monotonic budget and sleeps of at most50ms. Acquisition failure leaves token data unchanged; cleanup failures report possible committed state.
- Include the previously merged cache identity and test portability fixes. POSIX flock and read-only authentication retain their existing paths.
- Validation: source candidate full local regression917 passed/14 skipped; independent Windows PS5.1 fixed-package acceptance13 passed, four groups of12 managers completed. Original baseline failures/aggregate exit1 remain recorded. Job timeout termination, NTFS ACL/replacement and network filesystems remain unverified.

中文：Windows协作管理器通过线程/区域锁串行化legacy/v2四管理事务，10秒区域获取预算、最多50ms睡眠；失败时保留写前拒绝或可能已提交的准确结果。包含既有缓存身份与测试移植修复。原生PS5.1的13项通过，四组各12管理者完成；Job超时终止及ACL/替换/网络文件系统边界未验。

## v1.26.0 (2026-11-19) — Compatible MCP result contracts

- Failed MCP calls add `structuredContent.vmware_error` with string `error` and nullable `hint`, retaining legacy text and structured business fields. SDK ToolError frames use the same view; success/preview values, Python tool returns, cancellation and audit/Policy behavior remain unchanged.
- Export `page_envelope` and `next_offset` for offset-capable tools. Keep the six existing list fields; add explicit offset/continuation metadata without inventing pagination on non-offset tools.
- Dependent skill migrations follow this library release. VDI/PrivateAI retain their legacy truncated semantics and add only next_offset in this stage.

中文：失败帧新增统一错误视图，保留旧文本、业务字段、成功/预览结果与安全机制；提供公共分页 helper。先发布共享库再迁移组件，VDI/PrivateAI 本阶段保留旧 truncated 语义并增加 next_offset。

## Unreleased

- Serialize cooperating Windows token-management threads/processes with a stable CRT region lock and a 10-second monotonic nonblocking acquisition budget (poll intervals at most 50ms); fail before updates on lock acquisition errors and report possible committed state on cleanup errors. POSIX flock, formats and read-only authentication remain unchanged.
- Windows协作token管理器新增线程/区域锁；加锁失败在写前拒绝，清理失败明确可能已提交；POSIX flock、格式及只读认证保持。

- Include ctime and device identity in token-store cache stamps so inode reuse with a restored mtime does not hide revocation; add a deterministic Linux-collision regression.
- token 缓存指纹补充 ctime 与设备标识，防止 inode 复用且 mtime 恢复时漏掉撤销，并补充确定性回归。

## v1.24.4 — audit error minimization and undo-store recovery

* Update public author/project contact metadata to `zhouwei008@gmail.com`.

* `vmware-audit log --last`, `export --limit` and `undo-list --last` reject zero/negative bounds before store access. This prevents false-empty output and SQLite negative-limit exports that read every row.
* Raised MCP tool exceptions still audit as errors, but the row now stores only the scrubbed message and exception class. It no longer persists a traceback containing internal paths or caller data (HLD §8.2).
* Undo storage retries initialization after a directory or database failure. Each lost inverse produces a parameter-free stderr warning; a successful platform operation still succeeds. Undo queries and status updates report storage errors explicitly instead of appearing empty, and the CLI renders those failures without a traceback.

## v1.25.0 (2026-11-10) — Enforce VM resize limits from backend state

Implement CPU/memory percentage limits for the updated AIops backend using actual current sizing and configuration-version binding; malformed limits or required missing evidence fail closed. Isolate audit failure signals and credential redaction while preserving shared state and import aliases. Generic caller parameters do not establish a resize percentage; initial creation/clone tasks and other products are outside this scope; post-deployment resizing through this backend remains checked.

Validation: existing suites, complete CLI/MCP surface comparison, structural guard checks and security scanning; exact results are retained in the private release record. Live 9.1/Supervisor, PAIS, NSX and Horizon validation is not established by synthetic tests.

中文：本轮修复和重构范围见上述说明；保留既有 Policy、审计及确认门。合成测试不代表 9.1/Supervisor、PAIS、NSX 或 Horizon 正向真机验证。

## v1.24.3 — a version-floor 404 no longer mentions an id

* **`version_remedy` no longer says "The id you passed is not the problem".** It reached calls that take no id
  (vmware-aria `list_findings` and `promql_query` on an 8.x appliance), telling the agent about an argument it never
  sent. It now says "Nothing you passed is the problem — the endpoint does not exist on this version", two
  characters shorter, so a skill's 300-character error cap still keeps "Upgrade, or point at a 9.0+ appliance".
  Found in the 2026-10-24 local conversation round.

## v1.24.2 — failed calls are isError frames

* **A call `@vmware_tool` audits as failed is now a failed MCP frame (`isError: true`).** Measured 2026-10-18 with a
  live gate over the family (handbook `scripts/lib/tool_failures_set_iserror.py`): about 270 of 349 tool calls in
  13 of 14 skills (all but vmware-aiops) answered a failure — `report_tool_failure` + `"Error: ..."`, or the `{"error": ...}` envelope — with
  `isError: false`. The audit row said `error`, the frame said success. A client that reads only the frame took
  those failures for successes; Pilot `--dispatch` already caught the `{"error": ...}` envelope itself, but read
  the string-shaped failures (mostly AVI's) as successes, including a failed undo during rollback. Only
  vmware-aiops marked its own frames.
* How: the decorator's own verdict marks the in-flight MCP request (outermost `@vmware_tool` call only — an inner
  tool's failure that the outer tool recovered from does not count; a tool not wrapped in `@vmware_tool` is never
  marked), and `serve.configure` installs a `tools/call`
  handler, for every transport including stdio, that re-wraps a marked result with `isError: true`. Content and
  `structuredContent` are byte-identical; only the flag changes. Prose is still never read: a string is a failure
  only when the tool declared it with `report_tool_failure`, the rule the audit row already follows. New module
  `vmware_policy.frame`.
* Skills need no change: every family server starts through `run_server`. Installs that resolve the newest Policy
  (`uvx`, `pip`, `uv tool install`) get it with this release; the family's locked venvs get it on relock.
* What counts is the audit row's rule (`_returned_failure`): a top-level truthy `error`, a one-row
  `[{"error": ...}]`, `outcome: "failed"` (so a Pilot `run_workflow`/`approve` whose workflow failed is an `isError`
  frame), or `report_tool_failure`. Known limit: a successful call that reports some other object's failure under
  a top-level `error` key is now also an `isError` frame; no such tool was found, but the family has not been
  surveyed for one. A marked frame skips the SDK's server-side output-schema re-check (FastMCP already validated
  the result).


## v1.24.1 — the audit row names the target a call used

* When a tool that acts on one target is called without its target argument, the audited parameters now also
  carry `resolved_target`: the target the connection used, from the skill's role resolver (HLD §18). The
  parameters the caller sent are recorded unchanged (`"target": null`). Before, `vmware-audit log` could not say
  which system such a call read.
* "Acts on one target" follows the role check's scope rules: the tool takes the skill's target argument (AVI:
  `controller`), or the skill's untargeted tools act on its default, and the skill has not tagged the tool as
  reading every target or none. Tools such as Monitor's `cross_vcenter_attention` or AVI's AKO tools get no
  `resolved_target`.
* Audit only: `guard()`, the per-target breakers and the CLI see exactly the same target as before.
* Needs a working resolver in the skill. Aria, Log-Insight, NSX, NSX-Security and VDI raised on every call before
  their fixes, so until those releases their rows are recorded as before.

## v1.24.0 — roles for network callers (HLD §18)

Several people or agents can share one HTTPS endpoint with different jobs. Existing tokens keep working as before
(as `admin`) until an operator runs `vmware-audit roles enable`; `token create --role` refuses until then. Two
things apply from this release either way: audit rows have a `role` column (empty until roles are enabled), and in
a server on a network transport a call with no authenticated caller is refused (a thread a tool started without
copying the caller's context, an internal path).

* **Roles.** Built-in `reader` (read tools, every skill and target) and `admin` (everything the server offers);
  custom roles in `$OPS_HOME/roles.yaml` name, per skill, `tools: read | "*"`, `allow_write`, `allow_escape` and
  `targets`, plus `approve: none | any | others` for vmware-pilot. Every key is required and "all" is `"*"`, so a
  truncated file refuses a role instead of widening it; the file must be owner-only and owned by the server's user.
  A role narrows what the server's account is used for; it never grants more than the account has.
* **Tokens with roles** live in `<token file>.v2` (`name:sha256:role`): an older vmware-policy on the same host can
  neither read nor rewrite them. `roles enable` moves every legacy token there (as `admin`, or `--assign NAME=ROLE`)
  and empties the legacy file, so older servers refuse every request rather than run unchecked. After that,
  `token create` needs `--role`. New: `token set-role`, `token list --long`, `roles enable | list | check`.
  The v2 file must belong to the server's user and sit in a directory others cannot write. Re-running `roles
  enable` finishes a run that stopped between its two writes, and refuses legacy lines an older `vmware-audit`
  wrote after opt-in rather than making them `admin`. `roles check` says what it cannot check (tool names per
  skill, composite reach): servers check those per call and name the tool when they refuse.
* **Enforced on every call** in `@vmware_tool`, before argument checks and deny rules: the tool, the target it
  resolves to (a tool that reads every target needs targets `"*"`), and for a composite tool every tool it can run
  (`reader` too). Refusals are audited as `denied` with `rule=role:<name>` and count toward the per-caller runaway
  budget. A role that cannot be used is explained in the server's log; the caller is told to run `roles check`.
* **Escape tools** (credentials, guest code, raw API paths, host files while `VMWARE_MCP_FILE_ROOT` is set) need
  `allow_escape`; `reader` never has them.
* **Per caller:** `tools/list` shows only what the role may call (not tools that read every target, for a
  target-limited role); server instructions list target addresses to `admin` only. A role change, and a `chmod`
  of the token or role file, applies from the token's next request.
* **Skills declare what policy cannot infer** (`vmware_policy.roles.declare_role_metadata`): escape tools, what
  composite tools reach, how a missing target resolves. A skill that has not declared admits `admin` only.
* Deny rules accept `roles:` next to `clients:`. Token and role changes are audit rows (surface `cli`), and a
  server writes a `roles_reload` row with the file's SHA-256 and roles each time `roles.yaml` changes under it.
* Host-path tools may not touch `<token file>.v2`, its lock and temp files, or `roles.yaml`, wherever the token file
  is. With roles enabled, a server whose tool registry cannot be read refuses to start.
* A `PolicyDenied` raised inside a tool (vmware-pilot's `approve`, by role) is audited with its rule.
* `token list` still prints one name per line; `--long` adds role and file.

## v1.23.1 — tools may not touch this server's own control files (HLD §18 step 0)

* **Security fix.** Tools that read or write a path on the server host (guest file download/upload, OVA and
  deployment-spec reads, kubeconfig output, bundle manifests) could reach this server's own files. Over HTTPS any
  token holder could overwrite `$OPS_HOME/mcp-tokens` or `rules.yaml`, or upload a skill's `.env` into a VM.
  `vmware_policy.hostpaths.check_host_path` now refuses any path that resolves (`~`, `..` and symlinks included)
  into `$OPS_HOME`, a `~/.vmware-*` skill directory, the directory of a `VMWARE_*_CONFIG` file, or the token file and
  TLS certificate/key a running server was started with. `@vmware_tool` checks the family's host-path parameters
  (`local_path`, `ova_path`, `spec_path`, `manifest_path`, `output_path`) before a tool runs, and each skill also
  checks where it opens the file, so CLI, plans and workflows are covered.
* **Over a network transport, host files are off unless the operator opts in.** Protecting the control files is not
  enough when a token holder could still write `~/.ssh/authorized_keys` or the installed packages, or read other
  secrets. Network callers may use host paths only inside `VMWARE_MCP_FILE_ROOT` (a directory the operator sets);
  unset, every host path is refused. stdio and the CLI keep the control-file protection only.
* Names are compared ignoring case (the default macOS filesystem would otherwise let `~/.VMWARE` through) and by file
  identity; `/dev` and `/proc` paths are always refused.
* `VMWARE_MCP_FILE_ROOT` must be an absolute path that is neither `/` nor the home directory or one of its parents —
  the server refuses to start otherwise — and it is matched by exact name plus file identity. The network rule is
  process-wide once a server is configured for a network transport, so a thread a tool starts cannot fall back to
  the stdio rule.
* Keep `OPS_HOME` a dedicated directory: everything inside it is off limits to these tools.

## v1.23.0 — load-balancer health check, request correlation, role-less accounts

* **`GET`/`HEAD /healthz` without a token** on the network transports, for a load balancer's probe. It answers
  `{"status": "ok"}` and nothing else (no version, targets or tools), accepts any `Host` (balancers probe by IP),
  and every other path still requires the token.
* **Audit rows carry the caller's correlation id.** The trace-id of a W3C `traceparent` header, else
  `X-Request-ID`, else `X-Correlation-ID`, reduced to `[A-Za-z0-9._:-]` and 128 characters, in a new
  `correlation_id` column (existing databases migrate in place; older rows, stdio and CLI read `''`).
  `vmware-audit log --correlation-id ID` filters by it, so a platform trace can be joined to this server's rows.
* **Role-less vSphere accounts (AIops#47).** `vmware_policy.access.login_has_no_session(si)` is True only when a login
  succeeded, vCenter shows no session for it, **and** a container view on the root folder is refused
  (NotAuthenticated / NoPermission) — so an account scoped to one folder, or holding only namespace permissions, is
  never refused. `no_role_message(target, cli)` is the shared teaching error the vSphere skills raise at connect time. `get_access_info`'s reason for a missing session now
  names the role.

## v1.22.0 — session pools and access self-diagnosis (HLD §16 D-13(2), §17 D-17)

* **Session pools.** `vmware_policy.pool.SessionPool` keeps up to `VMWARE_MCP_POOL_SIZE` (default 2) sessions per
  target. Over a network transport each call holds its own session per target for its whole body; tools return
  plain data, so nothing reads the session after the call. A call that already holds a session never waits for
  another target — it gets a temporary extra session instead — so multi-target calls cannot deadlock; a call that
  waits more than 300 s gets an error naming the target. Outside a call (CLI, stdio) one cached session per target,
  as before, kept apart from the pooled ones so it is never handed to a call. Sessions are compared by identity: pyVmomi ServiceInstances all compare equal.
* **`run_server(..., pooled=True)`.** A skill whose connections come from a pool declares it; its calls on one
  target then run side by side up to the pool size, and calls naming no target are no longer serialized. Skills
  that do not declare it keep the 1.21.0 per-target gate.
* **`vmware_policy.access.vsphere_access_info`** for each vSphere skill's `get_access_info` tool: the target's
  account, what a tool needs (from the skill's requirements table) and whether the current session holds it on the
  root folder. `not_granted_at_root` is not reported as no access; a failed lookup is `undetermined`, and a
  summary with any undetermined tool says so rather than "granted". A table entry of `None` marks a tool decided by a permission
  vSphere cannot report here (e.g. a Supervisor namespace role): always `undetermined`. If the target refuses the batch
  (ESXi does not define vCenter-only privileges), each privilege is asked on its own, so only the ones it cannot
  check become `undetermined`; if even System.View cannot be asked (a dead link), it stops there. Names that come from the platform (account, role, object) are sanitized;
  `unknown_tool_message(tool, requirements)` lets a skill refuse a misspelled tool name before it connects.
* Every offloaded call now runs in a call scope. A returned iterator is drained inside it.
* The per-skill config loader (`mtime_cached_loader`) checks and reloads under a lock, so concurrent first calls
  load once and cannot store a stale value.

## v1.21.0 — MCP over HTTPS: tokens, caller identity, concurrency (HLD §16)

Every skill's MCP server can now serve the network: `<cli> mcp --transport https --cert C --key K --public-name N`
(or `--transport http` on loopback behind a TLS-terminating proxy). stdio stays the default and is unchanged.

* **Tokens.** `vmware-audit token create NAME` prints a token once and stores only its sha256 in
  `$OPS_HOME/mcp-tokens` (0600); `token list`, `token revoke` (takes effect on the next request). Every network
  request needs `Authorization: Bearer <token>`. Nothing binds without at least one token, plain `http` binds
  loopback only, and Host/Origin must be one of `--public-name`.
* **Fail closed.** Before binding, the server sends itself unauthenticated POST/GET/DELETE and refuses to start
  unless all three get 401, so an SDK change cannot silently leave it open.
* **Who called.** The audit `user` is `token:<name>` for network calls, and the surface is `mcp-https` /
  `mcp-http-loopback`. The server's `VMWARE_AUDIT_RATIONALE` / `VMWARE_AUDIT_APPROVED_BY` are not stamped on
  network callers' rows. Deny rules accept `clients: ["name-*"]`.
* **Concurrency.** Sync tools run in worker threads on network transports. Calls naming the same target run one
  at a time, different targets in parallel, and a call naming no target runs alone. A cancelled call frees its
  target only after its worker finishes, and the release cannot be interrupted. The runaway breaker is per caller;
  lifetime ceilings do not apply to a long-lived server.
* **Thread safety.** Policy reloads and checks share a lock (a half-loaded `rules.yaml` could read as "allow
  everything"); audit rotation is locked and never overwrites an existing archive.
* Every caller of an endpoint acts with that server's account: tokens identify callers, they authorize nothing at
  the platform. Run one endpoint per privilege level.

## v1.20.0 — tool exposure: offer only read tools, plus chosen write tools

New module `vmware_policy.exposure` (HLD §17 D-16). Every skill's MCP server can now offer a subset of its tools,
chosen once at startup; the skills wire it into `<cli> mcp` in their next release.

* `expose="read"` keeps only tools annotated `readOnlyHint: true`; `allow_write` keeps chosen write tools on top.
  A tool without the annotation, or with a hint that is not exactly `true`, counts as a write.
* Closed sets: an unknown `expose` value, an `allow_write` name that is not a write tool of that server, or
  `allow_write` without `expose=read` stops the server before it serves (`apply_or_exit` exits 2 with the reason).
  Pre-2.0 tool names are accepted through the 2.0 rename map.
* One source decides the whole setting: the `mcp` command's flags if either is given, otherwise
  `VMWARE_<SKILL>_MCP_EXPOSE` / `VMWARE_<SKILL>_MCP_ALLOW_WRITE`. A blank flag or an empty variable counts as not
  given, so a templated `--allow-write ${WRITES}` with an empty value cannot drop `EXPOSE=read`.
* The default (`expose="all"`) never touches the server object, so behaviour is unchanged for everyone who does not
  opt in, including launchers that call `mcp.run` themselves.
* `restrict_tools()` / `arestrict_tools()` give a launcher that imports a server object a public call instead of
  editing the SDK's private tool registry (Storage#18). They use only `list_tools()` and `remove_tool()`.
* This limits what clients are offered; it is **not** authorization. The account's permissions decide what a call
  may change, deny rules still apply to every exposed tool, and a plan/workflow/batch tool carries every write it
  can execute.

## v1.19.0 — `limit` is checked before any tool runs; three write tools get write verbs

* **A `limit` below 1 is refused** for every MCP tool (`@vmware_tool`) and every guarded or audited CLI command,
  before the tool runs. Several skills sliced their results with `[:limit]` on paths that did not check it, so
  `limit=-1` silently dropped the last row and `limit=0` returned nothing while reporting success.
  * MCP: the call fails with a tool error (`isError`) reading `limit must be a positive integer (1 or more), got -1.
    Omit limit to use this tool's default.` It is raised outside the tool body, so it does not come back in a skill's
    `{"error": ...}` envelope. The MCP schema converts first, so `true` and `"5"` arrive as 1 and 5.
  * CLI: a `--limit` option on a guarded or audited command gets `Error: --limit must be a positive integer …` on
    stderr, exit code 2, no traceback, regardless of the skill's own CLI error handling. (Checked across every
    family CLI command with a `--limit` option.)
  * Either way the call is audited as an error. `limit` omitted (or `None`) and any positive integer are unchanged;
    omitting it gives the tool's own default, which for many tools is a page, not every row.
  * `ToolArgumentError` (a `ValueError`) is exported from `vmware_policy`.
* **Rename table: three write tools that had read verbs.** vmware-vks `get_supervisor_kubeconfig` →
  `issue_supervisor_kubeconfig`, `get_tkc_kubeconfig` → `issue_tkc_kubeconfig` (they mint credentials and write a
  file); vmware-pilot `plan_workflow` → `create_workflow_from_template` (it creates a workflow). Deny rules written
  with either name keep matching, as for the other 2.0 renames. Ships with vmware-vks 3.0.0 and vmware-pilot 2.0.0.
  A rule that is a glob can now match one more tool: `create_*` also matches pilot's `create_workflow_from_template`
  (`vmware-audit policy` lists every rule a rename widened).

## v1.18.2 — deny rules match across the 2.0 rename in both directions

* **A rule written with a 2.0 name now also refuses a 1.x skill calling the old name.** `~/.vmware/rules.yaml` is
  shared by every install on the host. After an operator changed `vm_delete` to `delete_vm`, a still-1.x vmware-aiops
  (calling `vm_delete`) was no longer refused. Policy now matches each rule against the tool's 2.0 name and its
  pre-2.0 name in that skill, whichever one the caller used (`pool_list` stays per skill: AVI ↔ `list_lb_pools`,
  VDI ↔ `list_desktop_pools`). A 1.x skill gets this once its environment has vmware-policy ≥ 1.18.2.
* **No more "widened" warning for rules written with 2.0 names.** A rule naming a 2.0 tool exactly is not reported;
  globs, and the one exact name whose meaning moved (`list_vm_snapshots`: vks' old name, aiops/monitor's new one), still
  are. Found by the integration review of the 2.0 release.

## v1.18.1 — one rename corrected in the 2.0 table

* vmware-debug's `case_timeline` is renamed to **`record_case_timeline`** in 2.0, not `get_case_timeline`: it
  records the correlation into the case ledger (a write), and a `get_` name told agents and vmware-pilot it only
  reads. The packaged rename table now matches, so a deny rule written as `case_timeline` keeps matching it.
  Found before vmware-debug 2.0.0 shipped; no released skill used the wrong name.

## v1.18.0 — audit records the entry point; deny rules keep working across the 2.0 tool renames

Backward compatible. Skills on 1.x keep working with it; the 2.0 skills require it.

* **Audit `surface` column** (HLD §16 D-14). The same tool name is reachable over MCP and from the CLI, so audit
  rows could not say which door a call used. Every row now records `mcp-stdio`, `mcp-https`,
  `mcp-http-loopback`, `cli` or `daemon`; existing `audit.db` files gain the column in place and older rows read
  as unknown. `vmware-audit log` shows it (column "Via") and filters with `--surface`. A writer passing an
  unknown value never breaks the call: the row is filed as `invalid:<value>` with an error log.
* **Deny rules written with pre-2.0 tool names keep working** (HLD §16 D-15). The 2.0 skills rename 170 MCP
  tools verb-first (`vm_delete` → `delete_vm`). Policy now matches every rule against a tool's new name **and**
  its old name in that skill, so no existing rule — exact or glob (`vm_*`, `*_delete`) — matches less than
  before. Some match more (`get_*` now also catches `get_vm_info`; vks's old `list_vm_snapshots` is
  aiops/monitor's new name): each rules load logs one line per such rule, and `vmware-audit policy` lists the
  tools. `vmware-audit policy --operation` takes `--skill` and gives the same answer enforcement gives.
  `vmware-audit log --tool` finds a tool's history under either name. `VMWARE_POLICY_DISABLED=1` skips the
  rename lookup, so the escape hatch works even on a damaged install.
* `vmware-audit log` fits an 80-column terminal again with the extra column: Tool is the column that wraps.

## v1.17.0 — audit redaction runs in linear time; a `confirm=False` preview is audited as `dry_run`

The family's destructive MCP tools now take `confirm: bool = False` (HLD §7, revised 2026-09-16) and a bare call
answers `{"action": "preview", ...}` without changing anything. `@vmware_tool` recognised a preview only by
`dry_run=True`, so every such call was recorded as `ok` — indistinguishable from the write — and a tool with an
`undo=` callable filed an inverse for a change that never happened.

* A result whose **top-level** `action` is `"preview"` is now audited as `dry_run` and records no undo token.
  A listing whose rows mention "preview" is data and still records `ok`.
* `audited_status()` takes an optional `previewed=`; the CLI surface (`@guarded`) is unchanged. The preview is
  decided from the tool's real result, so a `sensitive_result=True` tool's preview is recognised too.
* **Audit redaction no longer stalls on long text.** Five redaction rules began with an unanchored identifier
  prefix, so the engine retried a match at every character of an identifier: 2 000 characters of letters took
  0.2 s, 8 000 took 3.4 s, and a 50 000-character guest command held an MCP call for minutes inside the audit
  write — on every tool in the family. The prefixes are now anchored at the start of an identifier and the URI
  scheme is bounded to 64 characters; 100 000 characters redact in milliseconds. The output was compared with
  the previous rules on 200 000 generated strings with no differences.

## v1.16.0 — a failed call is never audited `ok`

A family survey on 2026-09-15 found failed calls recorded as `ok` on both surfaces. Reproduced here before the
fix (`tests/test_failure_statuses.py`, 17 of 28 red), all green after; HLD §8.2 / I-5 extended.

* **Calls that do not return normally.** `@vmware_tool` and `@guarded`/`@audited` caught `Exception` only, so a
  `SystemExit(1)` — which vmware-avi's ops raise for "not found" — or a Ctrl+C was filed `ok`. Now a non-zero or
  message `SystemExit` is `error`; `KeyboardInterrupt` and a cancelled MCP call (`asyncio.CancelledError`) are
  the new status `interrupted` (a long write the client gave up on may still be running). `SystemExit(0)` stays
  `ok`. The exception still propagates. An interrupted call is not reported to an armed pattern's circuit
  breaker: a cancellation says nothing about whether the remediation works.
* **Results that say the call failed.** Besides `{"error": …}`, a result with `outcome: "failed"` (vmware-pilot
  workflows; also a one-element list of such) is `error`. `ok` and `success` are **not** read: no producer in the
  family uses `ok: false` / `success: false` to mean "this call failed" without also carrying a truthy `error`,
  and vmware-aiops `vmk_ping` returns `success: false` as its *answer* (host unreachable, or an esxcli fault such
  as `Message too long` from an MTU probe) — reading it filed successful probes `error` and disagreed with AIops'
  MCP frame detector, which reads `error` only. `status` is not read either: `{"status": "error"}` is as often a
  successful poll of a failed task.
* **Typer ≥0.26 exits are recognised.** The CLI decorators matched only `click.exceptions.Exit`/`Abort`. From
  typer 0.26 `typer.Exit`/`typer.Abort` are typer's own classes, so in skills on typer 0.26+ (vmware-debug,
  -log-insight, -privateai, -vdi) a clean `raise typer.Exit()` was filed `error` with `{"error": ""}` and a
  declined `typer.confirm(abort=True)` was `error` instead of `rejected`. Both families are now matched (neither
  becomes a dependency). A non-zero exit with no reported message records `{"error": "command exited with code
  N"}` instead of an empty string.
* **CLI commands that print their failure and return.** `report_tool_failure(message)` now marks a
  `@guarded`/`@audited` command failed exactly as it marks an MCP tool, including one that then raises
  `typer.Exit(0)`. The signal is per invocation and never leaks into the next command — also when writing the
  audit row raises, which used to skip the reset on both surfaces.
* **Credentials inside a result's text are scrubbed.** `audit_call` ran the free-text credential scrubber over
  arguments but only the key-name net over results, so a result quoting text it was handed kept what that text
  carried: a vmware-debug probe with `password=…` and `https://user:pass@host` in an event filed both, from
  `incident_timeline`'s `sample_text`, in plain text. The scrubber now runs over results on every surface; the
  caller still receives the unmodified value.
* **The runaway guard compares the real arguments.** It fingerprinted the redacted copy written to the audit row,
  where every `sensitive_params` value is `***`, so calls that differed only in a redacted argument counted as
  identical and the 26th inside 120 s was refused — vmware-debug's `incident_timeline` with different events hit it.
  The fingerprint is now a SHA-256 digest of the arguments the tool received: different inputs never collide, and
  neither the arguments nor a secret in them is kept in memory (`tests/test_runaway_guard_sees_raw_arguments.py`).
* `vmware-audit log --status` accepts `interrupted`; `log` and `stats` both show it in yellow.
* **A lost audit row is never silent.** When `~/.vmware/audit.db` could not be initialised, the engine used to
  disable itself for the life of the process after one start-up warning, and a failed insert left only a
  `logging` warning most hosts never show. Now every lost row prints one line to stderr (`vmware-policy: audit
  row lost — <skill>.<tool> status=<status>: <reason> (audit db: <path>)`), with credentials scrubbed from the
  reason, and `AuditEngine.lost_rows` counts losses in the process (thread-safe). The engine retries
  initialisation on the next write — also after a failed *write*, so a database or directory deleted while the
  process runs heals on the following call instead of failing with `no such table` until restart. The traceback
  is logged at debug level only, not on every loss.

## v1.15.0 — CLI reads are audited; every CLI command declares its kind

**`@audited(tool=…)` for CLI commands that read a remote system or send data out.** No CLI read wrote
`~/.vmware/audit.db`: on a live Aria, `vmware-aria resource list` left the Aria row count at 86 while the same
read over MCP made it 87. `@audited` is the read counterpart of `@guarded` — the same `guard()` as the MCP read
tools (a deny rule on `list_resources` now stops `resource list` too) and one row with a truthful status
(`ok` / `error` / `denied`, a Typer exit recorded by its code) — without the confirmation layer. `tool` should
be the MCP twin's name so one rule and one audit query cover both surfaces; it defaults to the function name.
It marks the command `_is_audited`, never `_is_guarded`, so guarded-writes checks do not mistake a read for a
write. `@guarded` and `@audited` share one wrapper.

**`@cli_local(reason)` for CLI commands that reach nothing remote** — setup, version, local files, starting the
MCP server. It writes no row and requires a non-empty reason, so an exemption is a decision in the code.
Together with `@guarded` and `@audited` it lets every CLI command declare its kind (HLD I-9).

**The "declares no environment label" warning fires only when an environment-scoped deny rule exists.** guard()
resolves the target's environment on every call and logged that warning once per process for an unlabelled
target. A CLI command is one process, so with every CLI read going through guard() it would have printed on
nearly every command for users with no such rule — the case the message itself calls harmless. A resolver that
raises is still reported.

HLD §4.1, §8.1, I-8 (now "every call that reaches a remote system or sends data out") and I-9 are amended to
match.

## v1.14.0 — a dry run is audited as a dry run

**A dry run is audited as `dry_run`, not `ok`.** `--dry-run` maintenance windows and alert notes
sat in an operator's audit trail as plain `ok` — nine rows on the lab, 2026-09-14 — because the
only trace of the preview was `"dry_run": true` inside the params JSON, which `vmware-audit log`
does not show. The trail read as windows opened and notes posted that never existed. Both
enforcement surfaces (`@vmware_tool` for MCP, `@guarded` for the CLI) now record a call that
completed with `dry_run=True` as `dry_run` (`dry_run_bypassed` when the policy was disabled). A dry
run that fails is still `error`, and a dry run records no undo token, since it changed nothing.
`vmware-audit log --status dry_run` filters them. Rows written before this release are left as they
were.

## v1.13.1 — credentials no longer reach the audit database by any of four paths

A probe filed `"password": "hunter2"` in an audit row. The credential-key net ran on
*results* only; *parameters* were redacted only when a tool listed them in `sensitive_params`.
`audit_call` — the one writer every surface goes through — now applies it to parameters too,
matches credential words as the tail of a name (`vc_password`, `new_password`; `token_count` stays
readable), and runs the free-text scrubber over string parameters
(`arguments="mysql --password=…"`).

The CLI surface had fallen behind the MCP one: a `VMWARE_POLICY_DISABLED=1` CLI write was recorded
as plain `ok` (now `ok_bypassed`, as on MCP), and CLI error text skipped the credential scrubber.

**Environment rules follow the CLI's `--config`.** A command run with `--config prod.yaml` was
judged by the default config's labels, so a production target there matched no environment rule.
`@guarded` now points the skill's resolver at the command's config for the authorisation call.

The setup guide still described behaviour removed releases ago: that a missing PyYAML makes the
engine "silently allow all operations" (a decorated call now fails instead of running), and it
never mentioned that an unreadable rules file denies every operation. It now documents the four
rule sources. One part of the old text was and still is true: with no `~/.vmware/rules.yaml` the
packaged baseline applies, and it denies nothing — every operation is allowed by policy.

**OpenClaw could not show this skill to the model.** `metadata.openclaw.requires.config`
listed a *file path* (`~/.vmware/rules.yaml`), which OpenClaw reads as an `openclaw.json` key that
must be truthy — so the skill was "needs setup / not visible to the model" whatever was on disk
(verified on OpenClaw 2026.6.35). The rules file is optional anyway: without one the packaged
baseline applies. `requires.bins` also demanded `vmware-audit`, which a plugin install (uvx) never
puts on PATH. There was no `requires.env`. `requires` is now `anyBins: ["vmware-audit", "uvx"]`;
`optional.env` is unchanged.

**Install commands in the skill pin this release.** ClawHub reviews SKILL.md and references/,
not the package they install, so an unpinned `uv tool install` vouched for code nobody reviewed.
Every install command for this package in the skill now names this version.

## v1.13.0 — a version floor that says which of three things happened

`vmware_policy.compat` explains a 404 from a call that only exists on a newer
appliance as a version floor rather than a bad id. The generic remedy for a 404
is "verify the id — list the parent collection and copy an exact UUID", and on a
call the appliance simply does not have, that sends the operator hunting for a
UUID that was never the problem.

Three states, because two would lie:

* below the floor — name both versions, and say the id is not the problem;
* at or above it — return `None` so the caller keeps its own remedy. Telling
  someone on 9.1 to upgrade to 9.0 is worse than saying nothing, and it buries
  whatever actually went wrong;
* unreadable version — say what the capability needs, and assert nothing about
  their build. "We could not read it" must never render as "yours is too old".

`at_least()` pads before comparing. `(9,) >= (9, 0)` is `False` in Python — the
shorter tuple loses — so an appliance reporting a bare `"9"` would have been told
to upgrade to the version it was already running. A wrong branch, taken silently,
inside the module written to prevent exactly that.

Also `fsperms.assert_owner_only`, the shared assertion for tests. Eighteen sites
across the family compared `st_mode & 0o777 == 0o600` directly and every one of
them failed on a Windows test host — not because the product was wrong, but
because there are no POSIX mode bits there to compare, and nine real failures had
to be picked out of that pile. It keeps the exact-mode assertion where the
platform can express one, and falls back to "not readable by anyone else" where
it cannot. `fsperms` was written for this problem; the sources were moved onto it
and the tests were not.

## v1.12.1 — six leak shapes that were still standing, and two sentences that had been reversed

Round 3 of the VCF 9 field testing rebuilt the redaction corpus from this lab's
real password shapes (`@ * $ ^ ! #`) rather than the one the v1.11.0 work scored
itself against. Six shapes still passed through, and one both destroyed the
message and printed the secret:

    auth=('admin','PASS')   ->   auth=***'admin', 'PASS')

The value class excluded `)` but not `(`, so it matched the opening paren alone.
`auth=(...)` is how httpx and requests are called, so it is what a traceback
prints. The whole group is redacted now — the only reading that is safe whichever
element holds the secret.

The DSN rule excluded `@` from both halves of the userinfo. A vSphere SSO
username always contains one, so the rule never fired on this family's own URLs;
and an `@` inside a password truncated the match and printed the tail
(`https://admin:***@c1QJwp@nsx/` — a real password fragment). Both halves may
contain `@` now, anchored on the last one before the host, which is what a URL
parser does.

Three more had no credential keyword to key on at all: `curl -u user:pass`,
`--user`, `sshpass -p`, and netrc's whitespace-separated `login admin password
secret`.

**Over-redaction, which is not cosmetic here.** `password: not set` became
`password: *** set` — the sentence now says a password is set. `secret: not
configured` the same. Measured over this family's own status vocabulary, 12 of 17
phrases were rewritten and two reversed meaning. Status words and auxiliary verbs
are no longer treated as values; `password policy requires 15 characters` and
`Basic health check passed` were already protected and still are.

All of these were unreachable from current code paths and are hardening rather
than a live leak. A traceback is where an unreachable shape becomes reachable.

## v1.12.0 — one skill's environment resolver stopped answering for every other skill

**The headline is a measured control failure, not a hardening.** With a
`freeze-production-writes` deny rule on `prod-vc01`, a single
`import vmware_harden.mcp_server.server` took that rule from DENY to ALLOW.
Reproduced end to end in a venv holding all fifteen packages, against wheels
built from the previous release:

    BEFORE import vmware_harden   env='production'  allowed=False  rule=freeze-production-writes
    AFTER  import vmware_harden   env='local'       allowed=True   rule=default_allow

`set_environment_resolver` wrote one process-global slot and twelve servers
registered into it at import time, so the last one won for all of them.
vmware-harden's resolver answers a deliberate constant, `local` — true of its own
tools, which only ever write its local DuckDB twin, and false of every other
skill's targets.

The fix is the key, not the constant: `set_environment_resolver(fn,
skill="monitor")` stores per skill, `guard()` resolves under the skill it was
already given, and Harden's answer stays right for Harden. Registration at import
time is safe again as a result. The unkeyed form still works and still warns, so
a skill built against an older release behaves exactly as it did — mixed versions
degrade to today's behaviour, never worse.

**`additionalProperties: false` now means it at call time.** All 327 tool schemas
in the family declared unknown arguments closed and the runtime accepted them
anyway — `list_namespaces(target="vc", bogus_param_xyz="whatever")` returned 200.
FastMCP builds a pydantic model per signature and pydantic ignores extras, so a
model that guesses a filter argument's name wrong got the *unfiltered* result
with nothing to indicate anything was dropped. Missing *required* arguments were
always rejected, which is why the hole looked like it could not be there.
`describe_tool_parameters` now closes the generated model as well as the schema,
so the declaration and the behaviour cannot drift.

**New: `vmware_policy.fsperms`.** The `.env` permission check every doctor runs
was POSIX-only, and on Windows it failed on every run with a remedy that did
nothing — `chmod 600` exits 0 there and changes no bits. Measured on Windows
Server 2025: `before: 644 / chmod 600 exit=0 / after: 644`. `check_secret_file`
answers three states instead of two, and only a demonstrated exposure is a
failure; "this platform cannot tell me" is reported as that, with `icacls` as the
command that actually restricts the file. Passing quietly would be the other half
of the same mistake — the file holds the passwords.

**New: `vmware_policy.skill_name`.** `guard()`, `audit_call()` and the resolver
registry all key by a skill's short name; three callers deriving it three ways is
how those keys drift apart, and a drifted key silently resolves to the wrong
skill's environment.

All text reads in this package and its tests now name their encoding.

## v1.11.0 — the policy engine stopped failing open

**Read this before upgrading: one behaviour changes visibly.** An operator whose
`rules.yaml` cannot be read moves from *everything allowed* to *everything
denied*. That is the correct direction and it is why this is a minor bump rather
than a patch.

On a Windows host with locale cp936, reading the UTF-8 `rules.yaml` raised a
decode error, the exception was swallowed, and the engine continued with no
rules — so a `freeze-production-writes` rule that should DENY came back ALLOW.
Reproduced end to end in a child interpreter with an ASCII default codec, on
bytes asserted to be valid UTF-8 and invalid GBK, not by mocking the codec.

Two independent defects, fixed separately. `encoding="utf-8"` on all three text
reads — the report named one, and GBK often mojibakes rather than raising, so a
mis-decoded `pattern_id` would arm the wrong pattern rather than none. And
"unreadable" and "the operator wrote no rules" were the same state; they are now
distinct, and the first denies.

Every operation is denied, not just writes: `get_supervisor_kubeconfig` is a
READ tool that returns a live Supervisor JWT, and freezing exactly that is a
plausible operator rule. The denial names the file and the exit;
`VMWARE_POLICY_DISABLED=1` is checked above the rules, so the escape hatch does
not depend on rules loading, and a corrected file re-arms on the next call.

**The secret-redaction pattern was catching 41.7% of what it claimed.** Measured
against 60 leak shapes drawn from real vSphere/NSX/AVI/Aria exception text: 25
redacted before, 60 after, with no over-redaction of 10 benign controls. Four
distinct causes, not one — a `\b` anchor that let `access_token=` through, a
separator that could not be `":"` so `{"token": "abc"}` never matched, `@`
excluded from the value class, and whole shapes with no rule at all.
`Authorization: Basic <base64>` masked the word `Basic` and left the credential.
The keyword list is now derived from `_CREDENTIAL_KEYS` rather than written a
second time.

Also: a test named `test_unreadable_user_file_fails_permissive_and_loud`
asserted the fail-open and passed. The suite had the wrong failure direction
written down as the contract. It is inverted and renamed.

## v1.10.0 — the audit row stopped filing the credentials it records

Two additions, both consumed by every skill in the family. **Release this
before any dependant that uses them, and raise that dependant's floor to
1.10.0 first** — a skill calling the new API against 1.9.0 dies at import.

**The audit database was storing tool return values verbatim.**
`get_supervisor_kubeconfig`'s own docstring says "do not log or share", and the
`@vmware_tool` decorator wrapping it was logging it: a live Supervisor JWT,
plaintext, in `~/.vmware/audit.db`. Reproduced by reading the row back out of
SQLite, not inferred. The audit log is also the artefact most likely to be
copied off the machine, attached to a ticket, or handed to a vendor, which is
what makes it worse than an ordinary log leak.

Redaction that existed covered arguments (`sensitive_params`) and exception
text, and nothing at all covered a return value. Now two layers, both in the
shared decorator rather than in each tool, because a per-tool marker is one some
tool will forget (形态 #7):

- `@vmware_tool(sensitive_result=True)` — the declaration; the result becomes
  exactly `"[redacted: return value declared sensitive]"`, not truncated and not
  hashed, because a partial token in a log is still a finding.
- a credential-key net that runs on **every** audited result, declared or not.
  Exact key match, case-insensitive with `-`/`_` folded — not substring, so
  `token_count` survives.

The record itself is untouched: who, when, with what arguments, and whether it
succeeded. The returned secret was never part of that, which is why dropping it
costs nothing.

**Parameter descriptions now reach the JSON schema.** Across the family, 327
tools and roughly a thousand parameters had 0% coverage of `description`,
`enum` and `additionalProperties` — while 949 of those parameters were already
described in a Google-style `Args:` block that no client ever sees. On a real
estate that produced a silent failure with no error at any stage: a parameter
name guessed wrong is discarded and the tool returns the full unfiltered result;
a value guessed wrong (`power_state="running"`) returns 0 rows where there were
11.

`describe_tool_parameters(mcp._tool_manager._tools)` copies what is already
written, so the docstring becomes load-bearing and the two cannot drift. It
removes the `Args:` block from the description once copied — both travel in
every `tools/list` response, and leaving it bills the same sentences twice
against each manifest's token budget.

## v1.9.0 — packaging metadata: the PyPI page now links back to the source

`vmware-policy` is a transitive dependency of every skill in the family, so its
PyPI page is where a security reviewer lands when they ask what the thing
auditing their vCenter operations actually is. That page carried no Homepage,
no Source, no Issues link — the only route back to the repository was whatever
the README body happened to say.

- `[project.urls]` now declares Homepage / Repository / Issues / Changelog
  against `github.com/vmware-skills/VMware-Policy`.
- `README-CN.md` carries the `mcp-name` marker that most of the family already
  had. Functionally inert (the registry reads the README PyPI renders), but it
  removes an inconsistency that reads as an oversight.
- Ships as a Claude Code plugin (`.claude-plugin/plugin.json`). Policy has no
  MCP server — it is the audit and policy library the other skills depend on —
  so the manifest correctly declares no server.

No behaviour change: no new API, no changed signature, nothing in
`@vmware_tool`, `audit`, `policy`, `budget`, `undo` or `paths` moves. Skills
pinning `vmware-policy>=1.8.5,<2.0` need no action.

## v1.8.9 — moved to vmware-skills org + MCP Registry namespace io.github.vmware-skills/vmware-policy

Repo transferred from github.com/zw008 to github.com/vmware-skills (redirects preserve old links).
MCP Registry server renamed to `io.github.vmware-skills/*`; the old `io.github.zw008/*` entry is deprecated.
All in-repo links updated. No functional code change on this line beyond the org move.

## v1.8.8 — add the `guarded` CLI decorator (the CLI counterpart to `@vmware_tool`)

`vmware_policy.guarded` wraps a CLI command so it routes through the same
`guard()` + `audit_call()` core the MCP surface uses (HLD §4.1; invariants
I-1/I-3/I-8): one authorization gate, one audit row to `~/.vmware/audit.db`, on
every surface. It is leaner than `@vmware_tool` (no budget/pattern/undo machinery)
and classifies a declined confirmation as `rejected` rather than an error. Both
surfaces bind `(tool, params, target)` through the same reflection helpers, so a
deny rule scopes the CLI and MCP identically.

The skills adopt it in their own 1.8.8 releases; this release makes the core
available.

## v1.8.7 (2026-07-21) — the skill-level read-only switch is removed; read/write authorization is the vCenter account's job (RBAC)

### Removed: `VMWARE_READ_ONLY` / `read_only:` — give the agent a read-only service account instead

The skill-level read-only switch is gone. It was enforced only on the MCP tool
registry, and any agent with a shell (every SKILL.md grants `allowed-tools: Bash`)
could reach the same change one CLI command away — so it withheld the *tool*, not
the *capability*. It was never a real boundary.

To run an agent read-only, give it a **read-only vCenter/NSX service account
(RBAC)**. Writes are then refused at the platform, un-bypassably, regardless of
surface or shell — the one place read/write control cannot be stepped around. A
config still carrying `read_only: true` is ignored, with a one-time warning that
names the replacement (no silent behavior change).

### Removed: approval tiers and the declared-environment gate (via vmware-policy)

The graduated-autonomy approval tiers (`confirm`/`dual`/`review`) and the "declare
an environment or be refused" baseline are removed — they only ever fired on the
rarest configuration while carrying the family's most complex machinery. Opt-in
`deny` rules and the maintenance window remain, and apply identically wherever a
tool runs.

### Added: offline / air-gapped install docs

The README now covers installing from source without editable mode (for older
`pip`) and building wheels to carry onto an air-gapped host — the modern PEP 517
layout has no `setup.py` by design, which is expected, not a missing file.

This release also carries the accumulated fixes staged since 1.8.5.

## v1.8.5 (2026-07-20) — a denial from inside a tool body is a denial

### Fixed — an orchestrating call audited as a success it never was

`_pre_check` sets the status before raising, so a policy denial of *this* call
has always been recorded correctly. A denial arriving from **inside** the body —
a nested `@vmware_tool` call that policy refused, propagating outward — reached
the `except (PolicyDenied, BudgetExceeded): raise` branch with the status left at
its `"ok"` default. The outer call then audited as a success, and an armed
pattern's circuit breaker was told the same.

This is the shape vmware-pilot produces: a workflow step denied mid-chain, with
the audit trail showing the orchestrating tool completing normally.

Both wrappers are fixed. The sync and async wrappers are written out separately
in this file, and a mutation deleting the guard from the async one alone survived
the first version of the test — so there are now async tests for each.

### Documented — where `_returned_failure`'s boundary is, and why it is not narrower

v1.8.4 taught the decorator to read a returned error payload as a failure. The
rule keys on a truthy `error` key alone, which is wider than it looks: a result
that merely *describes* some other object's failure reads as a failed call.

Requiring `hint` alongside `error` would fix that — 122 of the family's 130
caught-error payloads are exactly `{error, hint}`. It would also stop detecting
roughly 25 genuine failures that carry no hint (vmware-aiops' plan guards,
vmware-pilot's terminal-state refusals), which is the original bug in the
opposite direction. Under-detecting is the worse failure, so the rule stays.

The cost lands where the ambiguity actually is. `{"state": "error", "error": ...}`
cannot tell a *model* whether the call failed or the thing it polled did either,
so those payloads now name the field for what it is — `vm_task_status` returns
`task_error`. The reasoning is recorded in the function's docstring rather than
left for the next reader to rediscover.

### Note for skill authors

`report_tool_failure()` shipped in 1.8.4 with no callers. Every skill that
returns a string error payload now calls it; see those release notes.

## v1.8.4 (2026-07-20) — a failure that is returned is now audited as a failure

### Fixed — `@vmware_tool` recorded returned failures as successes

A skill reports a failure in one of two ways. It raises, which the decorator has
always recorded correctly. Or it catches the exception and **returns** an error
payload — what `tool_errors` does for ~41 tools in vmware-aiops, and what every
hand-written `except` block across the family does. To the wrapper, the second
kind looked exactly like a successful call.

One missing distinction, three consequences:

| | before | now |
|---|---|---|
| audit row | `status=ok` for an operation that failed | `status=error` |
| undo store | a token recorded for a change that never happened | nothing recorded |
| circuit breaker | told `success=True` | told `success=False` |

The audit one matters most: in a family whose stated purpose is a trustworthy
audit trail, the log was not merely incomplete, it was affirmatively wrong. The
undo one broke an invariant `_record_undo`'s own docstring states — *"a recorded
undo always corresponds to a change that actually happened"* — so vmware-pilot
could offer to reverse a write that never landed. And the breaker is the third
layer of the recovery model CLAUDE.md mandates; a tool that fails by returning
could never trip it, which is why that layer had effectively never fired.

**Dict-shaped payloads are detected without any change in the skills.**
`{"error": <truthy>}`, and a one-element list of the same, are the family's own
documented envelope, so recognising them is reading a convention rather than
guessing. A falsy `error` key is a result reporting that nothing went wrong; a
multi-element list is a batch that returned partial results. Both stay `ok`.

### Added — `report_tool_failure()` for payloads that cannot carry a marker

```python
from vmware_policy import report_tool_failure

except Exception as exc:
    report_tool_failure(str(exc))
    return f"Error: {msg}"
```

Strings are deliberately **not** sniffed. Skills that hand back console text
(vmware-avi, vmware-log-insight) can legitimately emit output beginning with
"Error:" as *data*, and marking those calls failed would be the same misreport in
the opposite direction. Those skills call this instead.

The signal is a context variable rebound per call, so an inner tool's failure
cannot mark its caller failed — skills delegate in-process (vmware-aiops runs
vmware-monitor's library), and an outer tool that catches and recovers is still a
successful call.

### Note for skill authors

Skills adopt `report_tool_failure` from this release onward; the dict detection
needs no skill change and applies immediately.

## v1.8.3 (2026-07-20) — credentials resolve as a pair; documented env vars now exist

### Changed — version alignment

No functional change in this skill. The family release adds an env-var override for the per-target username in the credential-bearing skills; this package has no per-target credentials.

### Changed — `family_smoke.sh` 89 → 90 checks

Added the credential-variable comparison above. Also corrected one check's label:
it claimed "All [READ] list tools return the paginated envelope" while only
testing for a declared `list[dict]` return type. A tool annotated `-> dict` that
returns `{"total": N, "rows": [...]}` was invisible to it — including
vmware-monitor's own `list_virtual_machines`, which has its own auto-compact
shape. Verifying the real invariant means inspecting the returned value, so the
check keeps its narrower scope under an accurate name rather than a broad claim
it never enforced.

## v1.8.2 (2026-07-20) — the MCP server moves into the package namespace

### Fixed — co-installing two skills broke all but the last one

Every skill shipped its MCP server as a **top-level `mcp_server` package**. Python
has one top-level namespace, so installing any two of them into one environment let
the second overwrite the first — silently, with no error and no warning.

    uv tool install vmware-aiops   ->  49 tools   (correct)
    uv pip  install vmware-aiops   ->  27 tools   (Monitor's read-only server)

vmware-aiops depends on vmware-monitor, so this was not an edge case: **every pip
install hit it**, and the operator got 27 read-only tools where 49 were expected,
with all 35 write tools missing. Docker images, shared MCP hosts and CI runners that
install more than one skill were affected the same way.

The server now lives at `vmware_<skill>/mcp_server/`, a name only this package can
claim. Introduced 2026-02-26; it survived 70 releases because every test ran against
a single package in its own repo, where the local directory shadows site-packages —
the conflict was invisible by construction.

**Migration.** Console scripts are unchanged: `vmware-<skill>` and
`vmware-<skill>-mcp` work exactly as before, as does `"command": "vmware-<skill>",
"args": ["mcp"]` in an MCP client config. Only a direct `python -m mcp_server`
breaks; use `python -m vmware_<skill>.mcp_server`.

### Added — `references/agent-guardrails.md` in every skill

The operating rules for local and small models (Llama 3.3 70B, Qwen, Mistral via
Goose / Ollama / OpenShift AI) existed in two skills. They now ship in all 13, each
with its own tool counts and failure modes, and are linked from every SKILL.md.

### Changed — `family_smoke.sh` 85 -> 89 checks

Four additions, each closing a blind spot this release exposed:

- **No two packages may claim the same top-level import name.** The invariant behind
  the bug above. It does not test behaviour — it tests structure, because the
  conflict only *exists* when two packages coexist and every test ran against one.
- **A tool named in an error message must exist** in the family registry.
- **Feature-surface coverage** — a family-wide feature must appear on every layer
  that teaches it (README, SKILL.md body, setup-guide, capabilities, doctor).
- **Progressive Disclosure limits** — SKILL.md bodies <=3000 words, descriptions
  <=1024 chars.

## v1.8.1 (2026-07-19) — read-only mode reaches the surfaces that teach it

v1.8.0 put read-only mode in the code and documented it in the README only.
Every other layer was empty, and each serves a different reader: SKILL.md is what
the agent loads, setup-guide is what an operator reads while configuring, `doctor`
is where they verify it took. The gap had two concrete costs.

An agent read SKILL.md, called a write tool the gate had withheld, and got nothing
back — with no way to learn that the absence was a deliberate lockdown rather than
a fault. It reads as a broken tool, so the model retries or hunts for a workaround.

An operator who set the switch had no way to confirm it. The only signal was a line
in the MCP server's start-up log.

### Added — `read_only_status()`

Resolves read-only mode *and* reports where the answer came from
(`ReadOnlyStatus(enabled, source, raw, recognised)`), so each skill's `doctor` can
show the state without re-implementing the precedence chain. Ten copies of "build
the env var name, walk the chain" is ten chances to drift from the gate that
enforces it. A test pins that its verdict matches `read_only_enabled` case by case.

### Added — the gate is documented in this package's own SKILL.md

vmware-policy implements `apply_read_only_gate()` and said nothing about it in the
layer skill authors and agents actually read. SKILL.md, setup-guide and
capabilities now cover the API, the six-level classification ladder, all three
`FORCE_WRITE` entries with their rationale, and the exact fail-closed semantics —
two conditions abort startup, the unparseable-value case does not.

### Changed — `family_smoke.sh` 85 → 87 checks

Two additions, both closing gaps this release exposed:

- **Feature-surface coverage.** A family-wide feature must appear on every surface
  that teaches it. Read-only mode is the first entry; add the next feature to the
  manifest when it lands. This check would have caught the v1.8.0 gap the day it
  shipped. It looks at the SKILL.md *body*, because a mention inside the metadata
  JSON is a declaration for scanners, not instruction an agent reads — counting it
  as coverage is precisely what hid the gap.
- **Progressive Disclosure limits.** SKILL.md bodies ≤3000 words, descriptions
  ≤1024 chars. Neither was enforced anywhere, and both were breached during v1.8.0
  — found by a reviewer reading files rather than by CI.

## v1.8.0 (2026-07-18) — read-only mode, policy baseline that actually loads, list envelope

Driven by [VMware-AIops#31](https://github.com/vmware-skills/VMware-AIops/issues/31), where an
operator running Llama 3.3 70B (Goose / OpenShift AI, on-prem H100) had to hand-write 17
prompt guardrails to make tool calling reliable. A prompt is advisory; a model can ignore
it. Every guardrail that could be moved into the harness has been.

### Added

- **Read-only mode** (`readonly.py`). `apply_read_only_gate(mcp, skill, config_flag)`
  removes every write tool from a FastMCP registry, so `list_tools()` never offers them
  and the model cannot call what it cannot see. Resolution order: per-skill env
  (`VMWARE_<SKILL>_READ_ONLY`) → family env (`VMWARE_READ_ONLY`) → config `read_only:` →
  off. **Off by default** — nothing changes unless an operator turns it on.
  - Classification prefers the `[READ]`/`[WRITE]` docstring marker over the
    `readOnlyHint` annotation: the marker covers 245/245 tools, while vmware-harden and
    vmware-debug register through a `build_server()` factory that passes no annotations.
  - `FORCE_WRITE` overrides tools whose marker under-reports their effect. Currently three,
    all the same shape — read-only upstream, write-effecting locally: `vm_guest_download`
    reads only from the guest, but writes an operator-supplied local path and takes guest
    credentials; `get_supervisor_kubeconfig` and `get_tkc_kubeconfig` materialise a
    session-token credential file at a model-supplied local path.
  - **Fail-closed throughout.** An unenumerable registry or a removal that does not
    take effect aborts startup with `ReadOnlyGateError` rather than running open. An
    unparseable switch value (`VMWARE_READ_ONLY=ture`) does not abort — it resolves to
    *on* with a warning, so a typo locks the deployment down instead of leaving it open.

- **List-result envelope** (`envelope.py`). `paginated(items, limit, total, **extra)`
  returns `{items, returned, limit, total, truncated, hint}` — always all six keys,
  unknown values as explicit `None`. Fixes the reported failure where long responses were
  summarised as "no data returned": a bare `list[dict]` cannot distinguish a complete
  answer from page one, so the model guessed. Not yet adopted by the skills.

- **Declared environments** (`environment.py`). Skills register
  `set_environment_resolver(fn)` mapping a target name to the `environment:` its config
  declares, so policy scopes by a real declaration instead of by the target's name.

### Fixed

- **Policy rules never loaded on a fresh install.** The engine read only
  `~/.vmware/rules.yaml`; `rules_default.yaml` shipped as a fully commented-out template
  no engine ever read. Every deny rule, maintenance window and approval tier was
  therefore inert for anyone who had not hand-authored a rules file — which is to say,
  the entire graduated-autonomy engine added in v1.6.0 had never once run. A missing user
  file now falls back to the packaged baseline. A user file that exists but fails to
  parse does NOT fall back (applying rules the operator never wrote while theirs are
  broken is the wrong surprise); `active_rules_source()` and `vmware-audit policy` report
  which case you are in.

- **Glob patterns with a leading wildcard silently matched nothing.**
  `_pattern_match` honoured only a trailing `*`; everything else fell through to string
  equality. A rule written `operations: ["*_delete"]` parsed fine, read correctly, and
  never fired. Now delegates to `fnmatch.fnmatchcase`, so `*_delete` and `vm_*_snapshot`
  work. Environment patterns match by glob too, for the same reason.

- **Pre-release review** (same day, before publish): warn-mode no longer bypasses deny
  rules / maintenance windows; env-scoped deny rules no longer match undeclared targets
  and now glob like tier rules; quoted `'false'` switch values parse correctly; unknown
  risk levels and blank env-var values no longer crash or fail open; pattern-engine rate
  limits stay keyed per target; VKS kubeconfig tools force-classified as writes.

### Changed — migration, read this

- **Approval tiers now ship active.** Writes at medium risk and above are stamped with a
  `confirm` tier in the audit row (informational, never blocks). Irreversible operations
  and guest execution against a target declaring `production`/`prod` require a named
  approver via `VMWARE_AUDIT_APPROVED_BY` — a two-person rule that, until now, existed in
  code but could not fire.

- **`require_declared_environment: warn`** — the first half of a two-step migration.
  A state-changing operation against a target that declares no `environment:` still runs,
  but logs a warning naming the fix. **The next major release ships `true` and refuses
  it.** Declare `environment:` on your targets now and that upgrade is a no-op:

      targets:
        prod-vc01:
          host: vc01.corp.local
          environment: production

  Read-only operations are never affected, in either release. Preview what applies to a
  target with `vmware-audit policy --operation vm_delete --env <env>`. Opt out entirely
  with `require_declared_environment: false` or your own `rules.yaml`.

- **Rules written against the old `environments:` semantics go quiet.** Before 1.8.0,
  `environments:` was matched against the *target name*; a rule written
  `environments: ["prod-vc01"]` stops firing once that target declares
  `environment: production`. Rewrite such rules against declared environment names.

- **The missing-file kill-switch changed.** Pre-1.8.0, deleting `~/.vmware/rules.yaml`
  disabled all policy ("allow all"); now it falls back to the packaged baseline. The
  explicit off-switches are `require_declared_environment: false` in your own
  `rules.yaml`, or an empty `rules.yaml` (`risk_tiers: []`), or
  `VMWARE_POLICY_DISABLED=1` for a true emergency bypass.

### Notes

- Skills requiring these APIs must depend on `vmware-policy>=1.8.0`. Publish this package
  to PyPI **before** the skills that import from it.
- Version jumps 1.6.1 → 1.8.0 to rejoin the family line; the intervening releases were
  skipped under the "no empty version bumps" exception, which no longer applies.

### Fixed — pre-release review (2026-07-19)

- **A typo in `min_risk_level` crashed every tool call in the family.** `_risk_index`
  guarded the risk level declared in code, but the level an operator hand-writes in
  `rules.yaml` still reached a raw `RISK_LEVELS.index()`. `min_risk_level: mediun` — or
  simply `MEDIUM` — raised `ValueError` out of `check_allowed` on every call in all 12
  skills, naming neither the rule nor the file, and the audit row blamed the tool. This
  is the first release in which rules actually load, so it is the first release in which
  anyone writes that file. Values are now case- and whitespace-insensitive; an
  unrecognised one widens the rule (deny more, require a higher tier) with a warning,
  rather than narrowing it to the point of never firing.
- **`vmware-audit policy` reported ENFORCED for a switch that was off.** The command
  branched on truthiness while the engine parses three values, so the quoted string
  `'false'` printed "ENFORCED" directly above an "allowed" verdict for the same call. It
  now branches on `_parse_requirement` and prints an explicit OFF, which is
  distinguishable from the key being absent.

## v1.6.1 (2026-06-24) — version alignment

No functional changes — version bumped to stay aligned with the VMware skill family release.

## v1.6.0 (unreleased) — trust architecture (token budget, accountability, risk tiers, undo)

Substantial, backward-compatible harness upgrades from the 2026-06-22 strategy review
(BACKLOG.md P0, direction A). All additive — existing skills keep working unchanged
until they opt into the new features. **Affects the whole family on next install.**

### Added
- **Token/call hard budget + runaway breaker** (`budget.py`). Per-process ceilings via
  `VMWARE_MAX_TOOL_CALLS` / `VMWARE_MAX_TOOL_SECONDS` (opt-in), plus an on-by-default
  guard that trips when the same `(tool, params)` is hammered in a short window
  (`VMWARE_RUNAWAY_MAX`=25 / `VMWARE_RUNAWAY_WINDOW_SEC`=120). Raises `BudgetExceeded`
  (a hard stop) — the structural fix for the "delete one snapshot, burn 26k tokens"
  unbounded-call failure mode. Enforced from `@vmware_tool`.
- **Audit accountability fields** (`audit.py`): `rationale`, `approved_by`, `risk_tier`
  columns, with in-place ALTER migration for existing audit.db files. The decorator
  sources rationale/approver from `VMWARE_AUDIT_RATIONALE` / `VMWARE_AUDIT_APPROVED_BY`.
- **Graduated-autonomy risk tiers** (`policy.py` `required_approval_tier`): rules.yaml
  `risk_tiers` map environment / resource tag / min-risk → tier (none/confirm/dual/review);
  dual/review tiers are denied without a recorded approver.
- **Undo-token primitive** (`undo.py`): `@vmware_tool(undo=...)` records a write's inverse
  descriptor to `~/.vmware/undo.db` and tags the result with `_undo_id`. CLI
  `vmware-audit undo-list` / `undo-show`. Recording only — execution stays in vmware-pilot.
- **Relocatable state dir** (`paths.py` `ops_home()`): `OPS_HOME` relocates harness state
  (default `~/.vmware`, fully back-compat); budget env vars accept an `OPS_*` alias.

### Notes
- `_bind_params` now applies declared defaults so env scoping + risk-tier matching see the
  effective target/tags even when a caller relied on a default value.
- 120 tests pass; bandit 0 Medium+. Version/publish coordination with the family is a
  release-time decision (candidate: family-wide v1.6.0).

## v1.5.37 (2026-06-12) — backlog: stop advertising an unimplemented feature

### Changed
- "limits" removed from the `@vmware_tool` feature list / docs — `change_limits` was a documented no-op;
  it's now clearly marked reserved/not-enforced (still logs a warning) rather than implying enforcement. (#2)

## v1.5.36 (2026-06-12) — shared-decorator correctness (affects the whole family)

### Fixed
- **`@vmware_tool` now supports async tools** — an `async def` tool was previously audited as "ok"
  with an un-awaited coroutine as its result.
- **Positional arguments are now audited and policy-scoped** — only `kwargs` were captured before, so
  a positionally-passed `target` vanished from the audit log and bypassed environment deny-rules.
- **Malformed maintenance window now fails closed** (deny + teaching error) instead of allowing
  high-risk operations 24/7.
- **Audit-log rotation checkpoints the WAL before renaming** — un-checkpointed frames could be lost.
- **Pattern matcher prefers an armable match** instead of letting an expired/unsigned pattern shadow it.
- `timeout_seconds` now logs a warning when exceeded (documented as advisory); `sanitize()` strips
  control characters before truncating and returns "" for None.

### Added
- `reset_engine()` / `reset_policy_engine()`, lock-guarded singletons, and a path-mismatch warning.

## v1.5.35 (2026-06-10) — security hardening: stop leaking credentials in logs & audit (affects all skills)

Shared dependency — these fixes protect every skill in the family.

### Fixed
- **Bypass-mode logging** no longer prints parameter *values* (which could carry
  passwords/tokens). When `VMWARE_POLICY_DISABLED=1`, only parameter *names* are logged.
- **Policy check** now receives the already-redacted `safe_params`, not the raw `kwargs`.
- **`_redact()`** recurses into lists/tuples, so secrets nested in collections
  (e.g. `{"targets": [{"password": "..."}]}`) are masked in audit records.
- **Exception text and tracebacks** are sanitized and secret-pattern–redacted
  (`password=…`, `token: …`) before being written to the audit DB.
- **Audit storage** directory is created 0700 and the DB (incl. WAL/SHM) 0600.

This release aligns the whole family back to a single version (1.5.35); vmware-policy and vmware-pilot return to the shared number after sitting at 1.5.22.

## v1.5.22 (2026-05-08)

**Family alignment** — no source changes in this skill.

- **align:** Tracks v1.5.22 family bump driven by Smithery onboarding for vmware-avi / vmware-harden / vmware-pilot.

## v1.5.21 (2026-05-08)

**Family alignment** — no source changes in this library. Skipped v1.5.20 family bump; this is the catch-up release.

- **chore:** Untracked `.venv/` from the repository (was committed by mistake; `.gitignore` already excludes it). Removed 1832 files from version control with no functional change.
- **align:** Tracks family v1.5.20 + v1.5.21 alignment.

## v1.5.19 (2026-05-06)

**Security + concurrency fixes** in pattern engine.

- **fix(patterns):** Approval gate now requires BOTH `signed_by` AND `approval.status == "approved"`. The previous AND-style condition (`if not signed_by AND status != "approved"`) let signed-but-rejected patterns retain their original risk classification, which was the opposite of intended behavior (yjs review 2026-05-06; CLAUDE.md 踩坑 #30).
- **fix(patterns):** `get_pattern_engine` singleton initialization now uses `threading.Lock` with double-checked locking to prevent multiple PatternEngine instances under concurrent first-access in multi-threaded callers.
- **smoke:** Family `scripts/family_smoke.sh` now recursively walks every Typer subcommand to trigger lazy imports.
- **align:** Family version bump to v1.5.19.

## v1.5.18 (2026-05-02)

**Bug fix from external code review (2026-05-02 by Hermes Agent / MiniMax-M2.7)**

- **fix:** `patterns.py` — pattern YAML now accepts the canonical rate-limit keys `max_per_hour` / `max_per_day` alongside the legacy `max_per_hour_per_host` / `max_per_day_per_cluster`. The dataclass field is `rate_max_per_hour_per_target` (target-agnostic), and the new keys remove the host/cluster naming mismatch flagged in review. Old keys still work — zero breakage for existing pattern files.
- **dev:** `[dependency-groups]` block aligned with the rest of the family — `pytest`, `pytest-cov`, `ruff` all available via `uv sync --group dev`.
- **align:** Family version bump to v1.5.18.

Tests: 16/16 pattern engine pass.

## v1.5.17 (2026-05-01)

**L5 auto-remediation pattern matcher integrated into `@vmware_tool`** — the v1.5.16 PoC scaffolding (design doc + extractor) now has a runtime engine.

- **feat:** New module `vmware_policy/patterns.py` — `PatternEngine` singleton. Loads signed YAML patterns from `~/.vmware/auto-remediation-patterns/*.yaml` with hot-reload on mtime. Validates schema, action signatures, and approval state.
- **feat:** `@vmware_tool` decorator integration — matched + armed calls have `_pattern_id` and `_pattern_armed` annotated on the result dict and the audit row. Outcome reporting in the `finally` block updates circuit-breaker state.
- **feat:** Per-`(pattern_id, target)` rate limiting — sliding hourly + daily windows. Per-target circuit breaker — configurable threshold (default 3 consecutive failures) and cooldown (default 24h).
- **safety:** Patterns must be signed (`approval.signed_by` non-empty + `status=approved`) AND classified `risk: low + reversible: true + repeatable: true` to be armable. Unsigned and high-risk patterns load for inspection but never arm. Failure modes are fail-open: load/match errors never block tool calls.
- **docs:** `docs/auto-remediation-patterns.md` now reflects the shipped surface and the deferred items (trigger-against-historical-audit, auto-execution daemon, post-action validation, persistent state across restarts).
- **align:** Family version bump to v1.5.17.

Tests: 34 → 52 passing (16 pattern engine + 2 decorator integration).

## v1.5.16 (2026-04-30)

**Enterprise Harness Engineering alignment** — adapted from the Linkloud × addxai framework articles ([part 1](https://mp.weixin.qq.com/s/hz4W7ILHJ1yz_pG0Z1xP-A), [part 2](https://mp.weixin.qq.com/s/F3qYbyB3S8oIqx-Y4BrWNQ)).

- **feat (PoC):** New `docs/auto-remediation-patterns.md` design doc — schema, lifecycle, and three hard conditions (risk:low + reversible + repeatable) for the L5 automation level from the EHE framework.
- **feat (PoC):** New `scripts/extract_patterns.py` — scans `~/.vmware/audit.db` for candidate L5 patterns, applies thresholds (≥5 successes, 0 failures, ≥2 distinct operators, low-risk only, denylist), prints YAML stubs for human authoring.
- **align:** Family version bump 1.5.14 → 1.5.16 (skipping 1.5.15 to align with the rest of the family).

## v1.5.14 (2026-04-21)

**Bug fixes from code review by @yjs-2026 (follow-up)**

- **fix:** `audit.py` — `query()` and `stats()` SQLite connections now wrapped in try/finally to prevent leaks on exception
- **fix:** `audit.py` — archive filename now uses `datetime.now(tz=timezone.utc)` consistent with audit record timestamps

## v1.5.13 (2026-04-21)

**Bug fixes from code review 2026-04-20**

- **fix(P0):** `audit.py` — `stats(days=N)` now correctly computes date range using `timedelta(days=days)` instead of ignoring the `days` parameter entirely
- **fix:** `policy.py` — `_check_limits()` now logs a warning when `change_limits` are configured but not enforced, instead of silently doing nothing
- **fix:** `policy.py` — `_in_maintenance_window()` now uses `datetime.now(tz=timezone.utc)` instead of naive `datetime.now()` for correct timezone handling
- **fix(security):** `decorators.py` — `_redact()` now recurses into nested dicts to redact sensitive values at any depth

# VMware Policy — Release Notes

<!-- weekly-highlights:2026-12-07:start -->
## This week — 7–13 December 2026

Based on main and published releases at the time of this update.

- No new runtime changes or package release this week; 1.26.0 remains the shared released baseline used for the coordinated family validation.
- Monitor, Storage and VKS now require Policy >=1.26.0 in their own new releases. That consumer dependency change is not a new Policy release or proof of host-side human confirmation.

### 中文

- 本周没有新的运行时代码变更或包发布；家族统一验收继续使用已发布的 1.26.0 共享基线。
- Monitor、Storage、VKS 在各自新版本中要求 Policy >=1.26.0；消费方依赖调整不等于 Policy 新发版，也不证明宿主已完成人工确认。
<!-- weekly-highlights:2026-12-07:end -->

## v1.5.12 (2026-04-17)

**Security & bug fixes from code review by @yjs-2026**

- **fix(security):** `_rule_matches` empty `operations: []` bypass — deny rules with empty operations list matched ALL operations instead of none, causing whitelist leak
- **fix(security):** `sanitize()` now strips Unicode Format characters (Cf category: zero-width spaces, bidi overrides) — closes prompt injection vector
- **fix:** `_maybe_reload` clears stale rules and logs warning when policy file is deleted, instead of silently using outdated rules
- **fix:** `_maybe_reload` logs exceptions instead of silently swallowing them (`except Exception: pass`)
- **fix:** `VMWARE_POLICY_DISABLED=1` bypass now logs full operation context (operation, env, risk_level, params) for audit trail

## v1.5.11 (2026-04-17)

- Align with VMware skill family v1.5.11 (AVI 22.x fixes from @timwangbc)

## v1.5.10 (2026-04-16)

- Align with VMware skill family v1.5.10

## v1.5.8 (2026-04-15)

- Align with VMware skill family v1.5.8 (NSX/AVI/Aria/AIops bug fixes)

## v1.5.7 (2026-04-15)

- Align with VMware skill family v1.5.7 (Pilot `__from_step_N__` fix + VKS SSL/timeout fix)

## v1.5.6 (2026-04-15)

- Align with VMware skill family v1.5.6

## v1.5.5 (2026-04-15)

- Align with VMware skill family v1.5.5

## v1.5.4 (2026-04-14)

- Security: bump pytest 9.0.2→9.0.3 (CVE-2025-71176, insecure tmpdir handling)
- Align version with VMware skill family v1.5.4

## v1.5.0 (2026-04-12)

### Anthropic Best Practices Integration

- **[READ]/[WRITE] tool prefixes**: All MCP tool descriptions now start with [READ] or [WRITE] to clearly indicate operation type
- **Read/write split counts**: SKILL.md MCP Tools section header shows exact read vs write tool counts
- **Negative routing**: Description frontmatter includes "Do NOT use when..." clause to prevent misrouting
- **Broadcom author attestation**: README.md, README-CN.md, and pyproject.toml include VMware by Broadcom author identity (zhouwei008@gmail.com) to resolve Snyk E005 brand warnings

### Policy-specific

- **Security fix**: Removed unused VMWARE_POLICY_CONFIG from metadata
- **Agent detection transparency**: Added documentation explaining which env vars are inspected for audit logging and why

## v1.4.5 — 2026-04-03

- **Security**: bump pygments 2.19.2 → 2.20.0 (fix ReDoS CVE in GUID matching regex)
- **Infrastructure**: add uv.lock for reproducible builds and Dependabot security tracking

## v1.4.0 — 2026-03-29

Initial release. Unified audit, policy enforcement, and sanitization for the VMware MCP skill family.

- `@vmware_tool` decorator: mandatory wrapper for all 162 MCP tools across 8 skills
- `AuditEngine`: SQLite WAL at ~/.vmware/audit.db, framework-agnostic (Claude/Codex/local)
- `PolicyEngine`: rules.yaml with hot-reload, deny rules, maintenance windows, risk-level gating
- `sanitize()`: consolidated from 22 duplicate implementations across 7 skills
- `vmware-audit` CLI: log/export/stats commands for querying audit trail
- Agent detection: auto-identify calling AI agent from environment variables
- Log rotation: 100MB threshold, keep 5 archives
- 34 unit tests, 70%+ coverage
