# 本地部署预检

[English 正本](deployment-check.md)

`vmware-audit deployment-check --manifest instance.json --format json` 读取显式
version-1 JSON 投影与已有本地引用。不请求 VMware、不监听、不加载消费者 config/doctor，
不自动发现或修改 OPS_HOME、规则、凭据和权限。

Policy 1.27.0 提供此 API，Monitor 2.8.0 的最低依赖为 Policy >=1.27.0,<2.0；
请在隔离环境安装准确发行版本。旧 Policy 缺此 API 时，新消费者命令友好退出2，既有命令保持。
AIops 源码适配器仍为单独验收候选，原 TERM 缺项开放，本批不发布 AIops。
消费者依赖更新分别交付。

## Manifest

[Schema](../vmware_policy/data/deployment_manifest_v1.schema.json) 和
[示例](../vmware_policy/data/deployment_manifest_v1.example.json) 定义全部字段。
必需字段只有整数 `schema_version: 1` 与已知家族 `skill`。每层对象封闭，未知字段、重复 JSON
键、非有限数和错误类型均拒绝。本地输入文件上限 1 MiB；不要放凭据或完整环境/配置文件。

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

配置字段均为操作者声明，描述一个选定部署/客户端，不概括全部后端。
`observed_at_utc` 是可选的带时区观察时间，报告生成时间另记 UTC。
`configured` 接受 transport、bind_host、port、public_name_present、backend_verify_ssl、
certificate_present、key_present。输出只保留 bind 地址类别：loopback/non_loopback/
unverified_name。后端 TLS 与 MCP 监听 TLS 分开；不进行握手或 DNS/SAN 验证。

`flags`/`environment` 接受 expose/allow_write；environment 另有 policy_disabled 布尔值，
投影服务端 `VMWARE_POLICY_DISABLED=1`。非空 expose flag 或非空 allow_write flag 选择整组
flag；否则用声明的 environment，再用库默认值，不混入预检进程环境。实际工具注册/保留写工具
来自服务启动观察。

`references` 接受 token_file、roles_file、audit_db、runtime_evidence。相对路径基于 manifest
目录，也接受绝对路径。输入 manifest 应私有保存，报告只给引用标识。令牌沿既有 legacy/v2
解析，只输出数量/可用性/角色模式，不含名称或摘要。自定义角色保留既有 owner-private 拒绝。
Windows POSIX 权限不可核时维持 unknown，不提供 NTFS ACL 保证。stdio 的网络 bearer/角色项
为 not_applicable。

审计只读取文件/sidecar 元数据；现有记录、活动/WAL 完整性、持久写能力均 unknown。
不打开 SQLite、不迁移/checkpoint/probe、不创建行或 sidecar。SQLite 只读访问仍可能需要 sidecar，
immutable 模式不能用来证明变化中数据库的完整状态（[WAL](https://sqlite.org/wal.html#read_only_databases)、
[immutable](https://sqlite.org/uri.html#uriimmutable)）。

## 显式服务导出

正常配置服务启动时，选择新的自有报告路径：

```sh
vmware-monitor mcp --expose read --deployment-evidence /owned/new-startup.json
# AIops: vmware-aiops mcp --expose read --deployment-evidence /owned/new-startup.json
```

这是服务启动，会保留既有配置/启动行为，随后按选定 transport 监听；本地预检命令另行执行。
导出在配置/暴露/auth 检查后、绑定前完成，测量注册表不调用后端工具。已有文件或 symlink 拒绝，
POSIX 新建排他文件 mode0600；未新增 Windows ACL 或父目录替换保证。请求的导出失败退出2并停止
该次启动；默认启动不导出且调用形状保持。无参数 `*-mcp` console 不变，选项通过
`vmware-monitor mcp` / `vmware-aiops mcp` 指定。

捕获 phase=configured_prebind、scope=effective_at_capture，含 UTC/PID/随机实例ID，只说明捕获时
配置状态，reachability 未测。序列化重读后全部选定事实都是未验证历史声明，current_effective
保持 unknown。PID/UUID/时间匹配、新文件或外部 current_effective 字段均不能重建内存来源信任。
报告在同一历史 scope 下给已识别工具名/数量、暴露模式和认证元数据，不复制任意快照文本。

## 输出与退出

JSON 与 text 使用同一 check 状态、reason/source/scope 与结论。
[报告 schema](../vmware_policy/data/deployment_report_v1.schema.json) 带版本。
安装包/版本标识本次预检进程，与 manifest/服务自述分列。缺引用明确 unknown，不输出全局安全/
合规评分。

* 退出1：声明中的不安全配置/发现，例如非 loopback HTTP、后端 verify 关闭、Policy bypass、
  不可用令牌元数据。
* 退出2：输入错误/解析错误，或当前状态未确定。普通有效报告保留 current unknown，按实际分类。
* 退出0：为完整通过报告预留，help 也退出0。

`--format text` 输出简明摘要。错误只给固定补救说明，不回显输入、解析器或文件异常原文。
仅保存/转发已审报告和证据；运行导出始终是历史观察。

## 验证范围

本地测试用合成凭据/配置、实际 CLI 与 SDK/ASGI 启动上下文，以及文件零改写比较。
Windows/Python/PowerShell 原生结果与缺服务条件在 PR/验收包独立列明。预检未新增平台 RBAC、
可信批准、持久审计或审计可写能力。
