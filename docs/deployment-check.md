# Local deployment checks

[中文](deployment-check-CN.md)

`vmware-audit deployment-check --manifest instance.json --format json` reads an
explicit version-1 JSON projection and existing local references. It performs no
VMware request, opens no listener, and does not load the consumer's config/doctor.
It does not discover or modify OPS_HOME, rules, credentials or permissions.

Policy 1.27.0 introduces this API. Monitor 2.8.0 declares Policy >=1.27.0,<2.0
as its minimum dependency; install exact releases in an isolated environment.
Older Policy versions without this API are refused by the new consumer command
with exit 2; existing commands keep their behavior. AIops's source adapter remains
a separately tested candidate while its original TERM gap is open; this batch
does not release AIops. Consumer dependency updates are delivered separately.

## Manifest

The packaged [schema](../vmware_policy/data/deployment_manifest_v1.schema.json)
and [example](../vmware_policy/data/deployment_manifest_v1.example.json) describe
all accepted fields. Only `schema_version: 1` and a known family `skill` are
required. Each object is closed; unknown fields, duplicate JSON keys, non-finite
numbers and incorrect types are errors. Local input files are limited to 1 MiB.
Do not put credentials or complete environment/config files in a manifest.

```json
{
  "schema_version": 1,
  "skill": "monitor",
  "configured": {"transport": "stdio", "backend_verify_ssl": true},
  "flags": {"expose": "read", "allow_write": []},
  "environment": {"expose": "all", "policy_disabled": false},
  "references": {"runtime_evidence": "startup.json", "audit_db": "audit.db"}
}
```

All supplied configuration fields are operator declarations. They describe one
chosen deployment/client, not every configured backend. `observed_at_utc`, when
supplied, is the declaration's timezone-aware observation time; report generation
has its own UTC. `configured` accepts transport, bind_host, port, public_name_present,
backend_verify_ssl, certificate_present and key_present. The host becomes only a
loopback/non-loopback/unverified-name category in output. Backend TLS and MCP
listener TLS are separate checks; no handshake or DNS/SAN validation is performed.

`flags` and `environment` accept expose/allow_write; environment also accepts
policy_disabled (boolean projection of the service's `VMWARE_POLICY_DISABLED=1`).
A nonblank exposure flag or nonempty allow_write flag chooses the entire flag
source. Otherwise the declared environment wins, then library defaults. The
preflight process's environment is never mixed into this resolution. Actual
registered tools/retained writes require the service startup observation.

`references` accepts token_file, roles_file, audit_db and runtime_evidence. Relative
paths are relative to the manifest directory; absolute paths are supported. Keep
the input manifest private. Reports expose reference IDs rather than paths.
Token inspection uses existing legacy/v2 parsing and returns counts/usability and
role-mode metadata, without token names/digests. Custom-role parsing preserves the
existing owner-private-file refusal. Windows POSIX-mode uncertainty stays unknown;
there is no NTFS ACL guarantee. On stdio network bearer/role checks are not applicable.

Audit inspection reads file/sidecar metadata only. Existing rows, active/WAL
completeness and persistent writeability are unknown. No SQLite open, migration,
checkpoint, probe, row or sidecar creation is performed. SQLite read-only access
can still need sidecars, and immutable mode is unsuitable to certify a changing
store ([WAL](https://sqlite.org/wal.html#read_only_databases),
[immutable](https://sqlite.org/uri.html#uriimmutable)).

## Explicit service export

In a normally configured service launch, select a new, owned report destination:

```sh
vmware-monitor mcp --expose read --deployment-evidence /owned/new-startup.json
# AIops: vmware-aiops mcp --expose read --deployment-evidence /owned/new-startup.json
```

This is a **service launch**, not the local preflight command. It retains normal
startup/configuration behavior and may subsequently listen according to the
selected transport. The export occurs after configuration/exposure/auth checks,
before binding. No backend tool is invoked to measure the registered inventory.
An existing export or symlink is refused; the exclusive new file uses mode 0600
on POSIX. Windows ACLs and parent-directory replacement protection are not added.
Export failure stops that requested startup with exit 2. The default launch has
no export or changed calling shape. The `*-mcp` no-argument console is unchanged;
select the option through `vmware-monitor mcp` / `vmware-aiops mcp`.

The captured phase is `configured_prebind`, scope `effective_at_capture`, with UTC,
PID and random instance ID. It proves configuration at capture, not reachability.
When serialized and read back, **all selected facts are unverified historical
claims and current_effective is unknown**. Matching PID/UUID/time, a fresh file or
a supplied `current_effective` value cannot recreate in-memory provenance.
The report includes recognized historical tool names/counts, exposure mode and
auth metadata with this same scope. It never imports arbitrary snapshot text.

## Output and exit codes

JSON and text share the same check statuses, reason/source/scope and verdict.
The JSON [report schema](../vmware_policy/data/deployment_report_v1.schema.json)
is versioned. Package/version facts identify the preflight process installation;
they are separate from the manifest and service claims. Unknown references stay
visible. No whole-deployment secure/compliant score is emitted.

* Exit 1: declared insecure settings/findings (such as non-loopback HTTP, disabled
  backend verification, Policy bypass, unusable token metadata).
* Exit 2: invalid input/error or unresolved current state. Valid ordinary reports
  retain unknown current state; this is expected and must not be rewritten as PASS.
* Exit 0: reserved for a complete passing report; help also exits 0.

Use `--format text` for a concise summary. Error diagnostics contain fixed remedy
text rather than raw input/parser/filesystem exception text. Store and forward
only the reviewed report/evidence files; a runtime export remains historical.

## Validation limits

Local tests use synthetic credentials/configs, actual CLI and SDK/ASGI startup
contexts, and zero-write file comparisons. Windows/Python/PowerShell native
results and any unavailable service conditions are recorded independently in the
release PR/acceptance records. No new platform RBAC, approval, durable-audit or
writeability capability is provided by this command.
