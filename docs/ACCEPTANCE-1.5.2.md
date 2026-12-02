# v1.5.2 验收清单（Agent 工具 + 免杀默认档位）

> 包：`release/toserver.exe`（1.5.2）+ `release/release-zips/*.zip`
> v1.5.0 / v1.5.1 的清单仍然有效（A–F、I–K），这里只列**新增**两组。

## M. Agent 工具（`payload_build` / `reachability_diag`）

> 前提：`ai.base_url / api_key / model` 已配好；`ai.consent_policy` 默认 `graded`（danger 工具需要点"允许"）。

| # | 操作 | 期望 | 状态 |
|---|---|---|---|
| M1 | 在 Copilot 里说：`给 192.168.1.28 的 8080 出个 linux amd64 的 light 载荷` | 弹出**审批**（payload_build 属 danger）→ 允许后返回：`id` / `size` / `sha256` / `download_url`，若托管开启还会有 `hosted_url` | ☐ |
| M2 | 打开「载荷」页 | 能看到 M1 生成的那条记录（同名、同大小、sha256 一致） | ☐ |
| M3 | 点下载 / 用 `hosted_url` 下载 | 文件可下载，大小与 sha256 与 M1 一致 | ☐ |
| M4 | 说：`为什么目标不上线？` | AI 调用 `reachability_diag`（**只读，不弹审批**），回答里能指出具体问题（例如没配 public_host / 协议与实际监听器不一致 / TLS 没证书） | ☐ |
| M5 | 故意把 `listener.public_host` 清空后重启，再问一次 M4 | `findings` 里出现"未配 public_host"；`ok=false` | ☐ |
| M6 | 调 `GET /api/v1/mcp/tools`（带 API Key） | 列表里出现 `payload_build`、`reachability_diag`，且 `level` 分别是 `danger` / `read` | ☐ |

⚠️ 说明：`payload_build` 是**真编译**（走 Go 工具链，几十秒）；`format=dll` 仍需本机 mingw，缺工具链会原样返回 400 与原因（与 B 组一致）。

## N. 免杀默认档位（Tier 0 落地）

| # | 操作 | 期望 | 状态 |
|---|---|---|---|
| N1 | 构建一个 Windows exe，**什么都不勾**（不开 garble/UPX，不填资源） | 响应 `evasion_selfcheck` 出现 `PE 版本资源/图标: 已注入`（默认中性预设），且不再出现"未注入（默认被查杀主因）" | ☐ |
| N2 | 产物右键属性 → 详细信息 | 能看到公司名 / 产品名 / 文件版本（来自中性预设），不是空白 | ☐ |
| N3 | 连构建两次同样的参数 | 两个产物的 sha256 不同（时间戳随机 + 配置块随机），不是同一份字节 | ☐ |
| N4 | 显式传 `resource_preset: "off"` 再构建 | `evasion_selfcheck` 显示 `PE 版本资源/图标: 未注入`（回到 v1.5.1 行为，用于对比） | ☐ |
| N5 | 勾上 garble 再构建 | `evasion_selfcheck` 显示 `garble 字符串混淆: 已应用`；用 `strings` 搜产物里 `go1.` 版本串应为空 | ☐ |

> 仍然**不承诺过杀软**：N 组只验证"默认档位更合理、且每一步都可见"。Tier 1/2（导入表瘦身、间接 syscall、ETW/AMSI、sleep 混淆、默认交付 loader）仍在路上。

## O. 回归

| # | 操作 | 期望 | 状态 |
|---|---|---|---|
| O1 | v1.5.0 清单 A/B/C/E 组 | 仍通过 | ☐ |
| O2 | v1.5.1 清单 I/J 组（终端历史、副驾驶多会话） | 仍通过 | ☐ |
| O3 | 「关于」页版本 | 头部与「项目信息」都是 **v1.5.2** | ☐ |

## 仍未做（不在本版）

| 项目 | 计划 |
|---|---|
| C2-Agent：战场图/行动图、planner/worker/guard、trace 检索（SOLUTION B 轨 M1–M3） | v1.6.0 |
| 免杀 Tier 1/2：导入表瘦身、间接 syscall、ETW/AMSI、sleep 混淆、默认交付 loader | v1.6.0 |
| Agent 工具第二批：`sessions_bulk_command`、`shell_*`、`module_exec`、`evidence_collect` | v1.6.0 |
| 轮询 Shell 的延迟提示文案 | v1.5.3 |

## 验收记录

| 组 | 通过项 / 总项 | 备注 |
|---|---|---|
| M Agent 工具 | /6 | |
| N 免杀默认 | /5 | |
| O 回归 | /3 | |
