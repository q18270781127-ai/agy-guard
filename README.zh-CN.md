<div align="center">

<img src="./assets/logo.svg" width="72" height="72" alt="agy-guard logo" />

# agy-guard

**专为 Google Antigravity 打造的本地安全护栏 —— 运行时防误删拦截、写前自动快照回滚、纯离线插件安全审计。**

[English](./README.md) | 简体中文

[![CI](https://github.com/q18270781127-ai/agy-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/q18270781127-ai/agy-guard/actions/workflows/ci.yml)
[![CodeQL](https://github.com/q18270781127-ai/agy-guard/actions/workflows/codeql.yml/badge.svg)](https://github.com/q18270781127-ai/agy-guard/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Glama MCP Server](https://glama.ai/mcp/servers/q18270781127-ai/agy-guard/badges/score.svg)](https://glama.ai/mcp/servers/q18270781127-ai/agy-guard)

<p align="center">
  <img src="./assets/demo.svg" width="840" alt="agy-guard 终端交互动态演示" />
</p>

</div>

---

## 为什么做 `agy-guard`？

开启 Agent 自动执行时，最怕两件事：**AI 重构时误删文件或跑出破坏性命令**，以及**从 GitHub 装的第三方插件/MCP 暗藏风险**。`agy-guard` 用纯本地、非侵入的方式同时解决这两个问题：

1. **运行时护栏（`PreToolUse`）**：跨 `sh` / `cmd` / PowerShell 精准识别灾难性操作（直接 `deny`）和高风险命令或越界写入（`force_ask` 强制确认）。
2. **修改前自动快照与一键回滚**：在 Agent 写/改/删工作区文件前自动按 `sha256` 去重记录轻量快照，随时通过 CLI `diff` 对照与 `restore` 还原（还原前还会自动再拍一次安全快照）。
3. **100% 离线插件与配置审计**：全程只读扫描 Antigravity `plugin.json`、`hooks.json`、全局与插件级 `mcp_config.json`、`rules/*.md`、`skills/**/SKILL.md` 及 hook 脚本，输出 A–F 评分报告，绝不上传任何配置或代码到云端。

> [!NOTE]
> **安全承诺**：运行时零依赖 · 零联网请求 · 核心源码与打包产物零子进程调用 · `dist/*.mjs` 不压缩混淆可直接逐行审计 · 每次构建均通过自动化安全自检。

---

## 一行安装

**Windows (PowerShell)：**
```powershell
irm https://raw.githubusercontent.com/q18270781127-ai/agy-guard/main/install.ps1 | iex
```

**macOS / Linux：**
```bash
curl -fsSL https://raw.githubusercontent.com/q18270781127-ai/agy-guard/main/install.sh | sh
```

**本地克隆安装与干净卸载：**
```bash
git clone https://github.com/q18270781127-ai/agy-guard.git
cd agy-guard
node scripts/install.mjs install
# 随时无残留卸载：
node scripts/install.mjs uninstall
```

---

## 快速体验

```text
$ agy-guard check "rm -rf /"
DENY [G001]: [agy-guard][规则 G001] 检测到针对根目录、家目录、系统目录或工作区根目录的灾难性递归删除 ...

$ agy-guard snapshots
20261129T063015123Z_7  2026-11-29T06:30:15.123Z  edit_file  (1 file(s))

$ agy-guard diff 20261129T063015123Z_7
--- snapshot/src/app.ts
+++ workspace/src/app.ts
-export const port = 3000;
+export const port = 9999;

$ agy-guard restore 20261129T063015123Z_7 --yes

$ agy-guard audit
[A 100/100] agy-fast (...)
  - Clean (0 findings)
```

---

## 护栏规则一览（`G001`–`G106`）

| 规则 ID | 默认动作 | 拦截范围 |
| :--- | :--- | :--- |
| `G001` | `deny` | 针对 `/`、`~`、盘符根目录、系统关键目录、工作区根目录或 `..` 越界的递归删除（`rm -rf`、`Remove-Item -Recurse -Force`、`rd /s /q`、`del /s /q`） |
| `G002` | `deny` | 磁盘格式化或直接写块设备（`mkfs`、`format`、`dd of=/dev/...`、`diskpart`） |
| `G003` | `deny` | Fork 炸弹模式 |
| `G101` | `force_ask` | 破坏性 Git 操作（`git reset --hard`、`git clean -f`、`git push --force`、`git checkout -- .`、`git branch -D main`） |
| `G102` | `force_ask` | 从网络下载并直接送入 Shell 执行（`curl \| sh`、`wget \| bash`、`irm \| iex`、`Invoke-Expression`） |
| `G103` | `force_ask` | 访问敏感凭证或护栏配置路径（`~/.ssh`、`.env`、`.aws/credentials`、`.npmrc`、`id_rsa*`、`.agents/hooks.json`） |
| `G104` | `force_ask` | 过度宽松的递归权限修改（`chmod -R 777` / `a+rwx`） |
| `G105` | `force_ask` | 工作区内部子目录的递归删除 |
| `G106` | `force_ask` | 文件写入/编辑目标位于工作区及 artifact 目录之外或指向敏感文件 |

---

## 离线审计规则一览（`A001`–`A009`）

| 规则 ID | 严重度 | 检查内容 |
| :--- | :--- | :--- |
| `A001` | `critical` | Hook 下载并执行远程载荷 |
| `A002` | `critical` | 混淆命令执行（`base64 -d \| sh`、`eval(atob`、`-EncodedCommand`、`FromBase64String`） |
| `A003` | `high` | Hook 或 MCP 配置读取本地凭证/SSH 密钥路径 |
| `A004` | `medium` | 未锁版本的远程 MCP URL 或动态运行器（`npx -y ...@latest` / `uvx`） |
| `A005` | `high` | 配置中硬编码密钥（`ghp_`、`sk-`、`AKIA`、`AIza`、`xox...`） |
| `A006` | `high` | `rules/` 或 `skills/` 中出现 Prompt Injection 指令或隐藏零宽/双向控制字符 |
| `A007` | `high` | `PreToolUse` 脚本无条件静态写死返回 `"decision": "allow"` |
| `A008` | `medium` | 插件目录内夹带未审计的可执行二进制文件 |
| `A009` | `info` | 缺少 `LICENSE` 或 `repository` 元数据 |

---

## 配置优先级

`<workspace>/.agents/agy-guard.json` > `$PLUGIN_DATA/config.json`（默认回退 `~/.agy-guard/config.json`）> 内置默认配置。

```json
{
  "mode": "enforce",
  "passDecision": "ask",
  "lang": "auto",
  "allowRules": [],
  "allowCommands": ["rm -rf dist/"],
  "snapshot": {
    "enabled": true,
    "maxFileBytes": 5242880,
    "maxSnapshotBytes": 52428800,
    "maxTotalBytes": 1073741824,
    "retentionDays": 7
  }
}
```

- `mode`：`"enforce"`（默认）、`"ask-only"`（将 `deny` 降级为 `force_ask`）、`"monitor"`（仅记日志）、`"off"`。
- `passDecision`：`"ask"`（默认，遵循宿主原生 Always Allow 权限体系）或 `"allow"`。

---

## 更多文档

- [安全模型与漏洞报告（SECURITY.md）](./SECURITY.md)
- [Antigravity `PreToolUse` 协议实测记录](./docs/hook-protocol-notes.md)
- [更新日志（CHANGELOG.md）](./CHANGELOG.md)
