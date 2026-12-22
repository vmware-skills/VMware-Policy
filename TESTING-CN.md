# VMware-Policy 测试入口

测试位于 `tests/`，本仓是产品仓库，与私有 handbook 分开。

```sh
make test-setup   # 按锁准备依赖，测试前单独执行
make test         # 全部本地回归，包含未标记用例和本地集成
make test-collect # 只收集同一组回归，不执行
```

没有 Make 时执行 Makefile 对应命令。测试使用 `uv run --no-sync`，不会隐式同步或修复依赖。
可传 `PYTEST_ARGS="--junitxml=/绝对路径/results.xml"` 保存结果。

- 本地回归：单元、模拟组件、临时数据库、真实本地 CLI/MCP 进程；不证明真机兼容性。
- 能力评估：合成夹具的质量观察，与回归闸门分开；不等于真实模型验收。
- 真机/UAT：需要明确授权、配置和验收步骤；`make test` 永不启用。

`unit`/`integration` 标记不是完整分类，不能只跑 `-m unit` 就声称全套通过。
默认排除 `lab` 和 `capability`，未知 marker 直接报错。

当前没有 capability 标记用例，单独选该层将返回 pytest 退出码 5，不能记 PASS。

真机步骤按具体模块与配置指南执行，没有通用真机命令；不得猜测目标、凭据和写权限。
缺环境只把真机层记为未运行，不替代本地测试，也不冒充 UAT 通过。对话/模型评估另行记录。

CI 只验证本地回归。
英文正本：[TESTING.md](TESTING.md)。

Windows覆盖分开POSIX设备/proc与可核权限前提、自定义角色的权限unknown拒绝契约；链接缺少权限1314列为前提跳过。token并发丢失和子进程捕获证据继续单列未解决项。WAL轮转测试分开持有读取连接时重命名被拒（保留全部记录并有警告）与读取连接关闭后成功轮转；仍需原生Windows确认。

模块入口子进程测试显式将子进程 stdout/stderr 设为 UTF-8，与父进程严格捕获编码匹配，并覆盖继承 GBK 编码的反例。
