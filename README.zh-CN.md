<div align="center">

<img src="assets/logo.svg" alt="SafeLatch logo" width="88" height="88" />

# SafeLatch (`safelatch`)

**10 秒零侵入离线 X 光审计、Shell 感知快照回滚与 `PreToolUse` 运行时防护层（支持 Antigravity / Claude Code / Cursor）。**

[![CI](https://github.com/safelatch-dev/safelatch/actions/workflows/ci.yml/badge.svg)](https://github.com/safelatch-dev/safelatch/actions/workflows/ci.yml)
[![CodeQL](https://github.com/safelatch-dev/safelatch/actions/workflows/codeql.yml/badge.svg)](https://github.com/safelatch-dev/safelatch/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/safelatch-dev/safelatch/badge)](https://scorecard.dev/viewer/?uri=github.com/safelatch-dev/safelatch)
[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-blue.svg)](package.json)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-339933.svg)](package.json)

**[English](README.md)** | **简体中文** | **[竞品与方案对比](COMPARISONS.md)**

</div>

## 快速开始（30 秒内体验价值）

**1. 零安装 10 秒安全与能力 X 光体检（只读扫描，不写任何 Hook）：**

```bash
npx -y safelatch@0.2.0 audit --workspace .
```

**2. 完整三层防线安装（支持 Antigravity CLI 与 Desktop 客户端）：**

```bash
# Antigravity CLI 原生安装
agy plugin install https://github.com/safelatch-dev/safelatch

# Antigravity Desktop / Node.js 环境（自动清理旧版 `agy-guard` 重复钩子，避免双倍拦截）
npx -y safelatch@0.2.0 install
```

<div align="center">
  <img src="assets/demo.svg" alt="SafeLatch 演示：10 秒 X 光审计、Shell 快照回滚与跨壳运行时防护" width="820" />
</div>

---

## 为什么必须把三层防线合为一体？

纯拦截器（如 `cc-safety-net`）只做事前阻断、不做文件快照恢复；Antigravity 原生 `/rewind` 仅回滚专用编辑工具的修改，**却会漏掉 Agent 通过 Shell（如 `sed -i`、重定向、删除脚本）改坏的文件**（[`google-antigravity#851`](https://github.com/google-gemini/antigravity/issues/851)）；而 `plugin.json` 清单规范本身也不声明插件背后真正挂载了哪些 Hook 脚本或远端 MCP URL（[`arXiv:2609.23809`](https://arxiv.org/abs/2609.23809)）。

SafeLatch 以 **0 第三方运行依赖、0 网络外连、0 `child_process` 调用** 将三者打通：

### 1. 离线插件/MCP/Skill 安全与能力 X 光透视（`audit`，TTFV < 10s）

无需安装 Hook、无需执行任意脚本即可完成纯本地体检：

- **多宿主精准扫描**：精准读取 Antigravity（`~/.gemini/config`、`.agents/`）、Claude Code（`~/.claude`、`.claude/`、`.mcp.json`）与 Cursor（`~/.cursor`、`.cursor/`、`.cursorrules`）的显式配置，绝不盲扫编辑器扩展缓存目录。
- **能力与网络透视表（Capabilities X-Ray）**：直接列出插件实际挂载的 `hookEvents`、本地 MCP、远端 MCP 端点、Rules 与 Skills 数量，一眼拆开插件黑盒。
- **JSONC 容错与脚本引用追踪**：内置无依赖 JSONC 注释/尾逗号解析，并沿着 `scripts/hook.mjs` → `dist/hook.mjs` 自动穿透追踪打包脚本。
- **低噪 `A004` 规则**：标准 `https://` 域名的远端 MCP 端点 **不扣分**（仅在 X 光表可见）；仅对明文 `http://`/`ws://`（`high`）、裸 IP 或临时隧道（`ngrok`、`trycloudflare.com`）以及未锁版本的 `npx -y` / `@latest` / `uvx`（`medium`）告警。
- **GitHub Code Scanning (`--sarif`) 与 CI Composite Action**：

```yaml
- uses: safelatch-dev/safelatch@v0.2.0
  with:
    path: "."
    fail-on: "high"
    upload-sarif: "true" # 需搭配 permissions: security-events: write
```

### 2. Shell 感知写前自动快照与 CLI 回滚（填补原生 `/rewind` 盲区）

每次非拦截工具调用前自动对受影响的工作区文件生成 `sha256` 去重快照：

- **同时覆盖文件编辑工具与 Shell 写/删命令**：
  - 编辑工具：`write_file`、`edit_file`、`mcp_agy-fast_fast_apply_edits`（同步涵盖 `hunks` 与 `verify` 命令目标）。
  - Shell 写/改/删：输出重定向（`>`、`>>`、`1>`、`&>`、`*>`）、GNU 与 macOS BSD `sed -i`、大小写敏感 `perl -i`、`tee`、`cp` / `Copy-Item`、PowerShell `Set-Content` / `Add-Content` / `Out-File`、`rm` / `Remove-Item` / `del`、`mv` / `Move-Item`、`git checkout` / `restore` 及 `mcp_agy-fast_fast_run_checks` 批量命令。
- **自动清理 Shell 新建残留文件（`existed: false`）**：对于原先不存在、由 Shell 重定向创建出来的新文件，回滚时自动清除并保留回滚前双保险备份。
- **恢复操作仅限 CLI**：故意不通过 MCP 暴露 `restore`，防止 Agent 在未获人工确认前擅自回滚工作区。

### 3. 跨 Shell 与防自毁运行时拦截（`PreToolUse`）

- **防自我卸载/关闭自保护（`G004`，`deny`）**：不可在工作区配置文件中放行，拦截 `agy plugin disable safelatch`、`safelatch uninstall`，以及篡改或删除 `~/.gemini/config/plugins/safelatch`、`~/.safelatch/config.json` 或 `.agents/safelatch.json` 的任何写删命令（含 `$GEMINI_HOME` / `$PLUGIN_ROOT` / `$PLUGIN_DATA` 变量展开）。
- **跨壳深度解析**：解包 `sh -c`、`bash -c`、`cmd /c`、`powershell -Command`、Base64 `-EncodedCommand`、`$()` 子命令，以及 Windows PowerShell `Remove-Item -Recurse -Force` / `irm ... | iex`。
- **完整保留 Antigravity 原生 `Always Allow` 体验（`passDecision: "ask"`）**：Antigravity 将钩子返回 `{}` 视为拒绝执行，因此 SafeLatch 对合规操作默认返回 `"decision": "ask"`，不破坏用户日常授权流（详见 [Hook 协议说明](docs/hook-protocol-notes.md)）。

---

## 方案对比矩阵

| 能力维度 | Antigravity 原生沙箱 + `/rewind` | `cc-safety-net` | 纯静态 Skill 扫描器 | **SafeLatch (`v0.2.0`)** |
| :--- | :---: | :---: | :---: | :---: |
| **10 秒零侵入 X 光透视 + SARIF 2.1.0 CI 导出** | — | — | 部分支持 | **完整支持** |
| **Shell 文件变更回滚（`sed -i`、`>`、`tee`、`Set-Content`）** | 无法还原 Shell（`#851`） | — | — | **完整支持** |
| **跨 Shell（`sh` / `cmd` / PowerShell）+ `G004` 防自我卸载** | 原生钩子 | 支持 | — | **完整支持** |
| **保留原生 `Always Allow` 交互流 · 0 依赖 / 0 外连** | 原生内置 | 部分支持 | 视具体工具而定 | **完整支持** |

更多深度对比与配合 `cc-safety-net` 的建议见 [COMPARISONS.md](COMPARISONS.md)。

---

## 非目标边界（Non-Goals）

- **不是操作系统级容器/系统调用沙箱**：与 Antigravity Terminal Sandbox 互补而非替代。
- **不是模型权重级提示词防火墙**：只对规则/Skill Markdown 做确定性静态扫描，并对具体工具调用做零网络本地裁决。
- **绝对不上传任何代码、提示词或日志**：源码与构建产物含 0 运行依赖、0 网络请求、0 子进程创建。

---

## 规则与配置参考

<details>
<summary><strong>查看运行时规则（<code>G001</code>–<code>G004</code>, <code>G101</code>–<code>G106</code>）、离线审计规则（<code>A001</code>–<code>A009</code>）与配置优先级</strong></summary>

- **Catastrophic `deny`（工作区不可降级）**：`G001`（根目录/家目录/系统目录/工作区根递归删除）、`G002`（磁盘格式化与块设备直写）、`G003`（Fork 炸弹）、`G004`（卸载/禁用或篡改 SafeLatch 插件与配置文件）。
- **Guardrail `force_ask`**：`G101`（破坏性 Git）、`G102`（下载并管道送入 Shell/PowerShell）、`G103`（敏感凭证与全局 Hook 配置访问）、`G104`（`chmod -R 777`）、`G105`（工作区内递归删除）、`G106`（越界写/敏感文件写）。
- **Offline Audit（`A001`–<code>A009</code>）**：远端执行（`A001`）、混淆执行（`A002`）、敏感路径（`A003`）、明文 HTTP/隧道/未锁版本跑手（`A004`，标准 `https://` 0 扣分）、硬编码密钥（`A005`）、提示词注入与隐藏 Unicode（`A006`）、静态硬编码 `"allow"` 钩子（`A007`）、未审二进制与超大文件（`A008`）、插件缺失 LICENSE/repository 元数据（`A009`）。
- **兼容升级提示**：从 `0.1.x` (`agy-guard`) 升级运行 `npx -y safelatch@0.2.0 install` 时，会自动清理旧 `plugins/agy-guard` 钩子以防双重触发，并继续兼容读取 `.agents/agy-guard.json` 与 `~/.agy-guard/snapshots` 历史快照。

</details>

## 安全政策与开源协议

- 安全架构、SHA 锁定策略与私有漏洞上报渠道见 [SECURITY.md](SECURITY.md)。
- 基于 [MIT License](LICENSE) 开源。
