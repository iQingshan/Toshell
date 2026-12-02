# v1.5.0 验收清单（照着一条条点）

> 包：`release/toserver.exe`（1.5.0）+ `release/release-zips/*.zip`（6 平台）
> 本文只覆盖**本版实际交付**的内容。标 🚫 的是**本版没做**的，别按它验收。

## 0. 准备

1. 复制 `configs/server.yaml.example` 为 `server.yaml`，改三处：`server.api_port`（面板）、`listener.port`（C2 端口）、`listener.encryption_key`。
2. 启动：`release\toserver.exe -config server.yaml`
3. 确认版本：命令行跑 `release\toserver.exe -version` → 应输出 `ToShell Team Server 1.5.0`。
4. 浏览器打开 `http://<面板IP>:<api_port>` 登录（口令见 `server.yaml` 的 `admin_password`，或首次启动生成的 `data/initial-admin-password.txt`）。

---

## A. 监听器按协议启动（issue #21-1 / #21-2 的根因）

| # | 操作 | 期望 | 状态 |
|---|---|---|---|
| A1 | `listener.protocol: tcp` 启动 | 控制台/日志出现 `[tcp-listener] TCP listener started on <host>:<port>`，**不出现** `[http-listener]` | ☐ |
| A2 | `listener.protocol: http` 启动 | 日志出现 `[http-listener] HTTP polling listener started on http://<host>:<port>`，**不出现** `[tcp-listener]`（以前这里会被 TCP 抢占，HTTP 压根不启动） | ☐ |
| A3 | `protocol: https` + `tls_enabled: true` + `cert_file`/`key_file` 指向证书 | ① 日志是 HTTP polling listener；② 浏览器直连 `https://<监听器IP>:<端口>/` 能弹证书（自签会警告，正常）；③ 证书是配置里那张 | ☐ |
| A4 | CDN + HTTPS（Cloudflare 回源 8443） | 源站用 A3 的配置；Cloudflare SSL 模式 `Full`/`Full(strict)` 后，面板/CDN 正常，不再 526 | ☐ |
| A5 | 健康接口（**登录后**在浏览器地址栏访问）`http://<面板IP>:<api_port>/api/v1/health` | 返回 JSON 含 `"listener":{"serving":"http","tls":true,"cert_fingerprint":"AA:BB:..."}`；`serving` 与 A1/A2 的选择一致；`cert_fingerprint` 与证书实际指纹一致（`openssl x509 -fingerprint -sha256 -noout -in cert.pem` 对比） | ☐ |
| A6 | 交互式 Shell（点会话 → 右侧面板 → 交互式 Shell）在 `protocol: http` 下 | 能正常连上并回显（以前一直"连接中"）；左侧「终端」侧栏行为不变 | ☐ |

> 说明：A2/A6 是同一个根因 —— 以前 `protocol: http` 也会被 TCP 监听器抢端口，导致 HTTP 端点（含 `/shell`）从未提供服务。

---

## B. DLL 生成（issue #20）

| # | 操作 | 期望 | 状态 |
|---|---|---|---|
| B1 | 本机**没有** mingw，构建 `format=dll`（windows/amd64） | 返回 **400** + 中文原因（"DLL 载荷需要与目标架构一致的 mingw-w64 gcc…"），**不是 500**、不是堆栈 | ☐ |
| B2 | 只有 32 位 mingw，请求 amd64 DLL | 400，提示"请求 amd64，但本机只有 i686-w64-mingw32"+ 安装命令 | ☐ |
| B3 | 装好 `x86_64-w64-mingw32-gcc`（或配 `builder.mingw_gcc_path`）后构建 dll | 构建成功，响应里 `evasion_selfcheck` 有内容；产物用 `dumpbin /headers` 看到 `DLL` 特征位，`dumpbin /exports` 能看到导出函数（默认 `Start`） | ☐ |
| B4 | 用 `rundll32 <dll>,Start` 或侧载宿主加载 | 能加载（联机行为另说），不报"不是有效的 DLL" | ☐ |

---

## C. 工具链报错分类（不再"服务器故障"）

| # | 操作 | 期望 | 状态 |
|---|---|---|---|
| C1 | 构建 `format=so` 但目标选 windows（或其它不支持组合） | 400 + 明确原因 | ☐ |
| C2 | 开 `upx_enabled` 但本机没有 upx | 400 + 原因（提示安装或关闭 UPX） | ☐ |
| C3 | 开 `garble_enabled` 但 garble 不可用 | 400 + garble 原话（版本不兼容等），不是 500 | ☐ |

---

## D. Agent 工具 panic 隔离（issue #21-5）

> 这条没有 UI 开关，按"稳定性"验：让 AI 副驾驶连续跑一批操作（列进程/取凭据/截图/建隧道），或者直接调 MCP 工具。

| # | 操作 | 期望 | 状态 |
|---|---|---|---|
| D1 | 配置 AI（`ai.base_url` / `api_key` / `model`），在 Copilot 里让它连续执行 ≥10 次工具调用 | 服务端**不退出**；任务正常返回 | ☐ |
| D2 | 故意构造失败调用（例如让它对不存在的 session 发命令、读不存在的文件） | 返回中文错误（含工具名），服务端仍在线，UI 不白屏 | ☐ |
| D3 | 若某项工具内部 panic（日志里会出现 `工具 X 执行时 panic（已隔离，服务端未受影响）`） | 进程存活，回答里给出该工具名的错误 | ☐ |

---

## E. 免杀自查表（Tier 0 第一步）

| # | 操作 | 期望 | 状态 |
|---|---|---|---|
| E1 | 构建任意 exe（默认档位、不开 garble/UPX/资源） | 响应 JSON 里 `evasion_selfcheck` 列出：档位、`Go 指纹擦除: 已应用`、`模板字符串混淆: 已应用`、`编译标志: -trimpath -s -w`、garble 状态、UPX 状态、`PE 版本资源/图标: 未注入`、`代码签名: 未签名` | ☐ |
| E2 | 构建页确认 garble 默认勾选 | 打开「生成载荷」页，`garble` 复选框默认**已勾选**（本机 garble 不可用时会被禁用并给原因） | ☐ |
| E3 | 勾上 garble 后构建 | 响应 `evasion_selfcheck` 显示 `garble 字符串混淆: 已应用`；产物里 `go1.` 版本串/`Go build ID` 已被擦除（`strings` 搜不到） | ☐ |
| E4 | 勾上「PE 版本资源预设 = neutral」构建 | 产物属性里能看到公司名/产品名/版本（非空），`evasion_selfcheck` 显示 `PE 版本资源/图标: 已注入` | ☐ |

> 注意：E 组**不承诺"过杀软"**。它只证明"默认档位比 v1.4.3 更合理、且做了什么一目了然"。Tier 1/2（导入表瘦身、间接 syscall、ETW/AMSI 等）不在本版。

---

## F. 回归（确认没被改坏）

| # | 操作 | 期望 | 状态 |
|---|---|---|---|
| F1 | `protocol: tcp` 下真实上线一台机器 | 会话上线、命令/文件/隧道可用 | ☐ |
| F2 | `protocol: http` 下真实上线一台机器 | 会话上线；一条命令上线可用（注意：v1.4.3 的载荷托管走**独立端口**，见 `listener.payload_host_port`） | ☐ |
| F3 | 载荷托管：构建 exe 后看 `hosted_url` | 形如 `http://<public_host>:<payload_host_port>/s/<token>/build-xxx.exe`，连续下载两次都成功 | ☐ |
| F4 | 会话列表 IP 列 / 隧道页归属会话 | 两行 IP（公网+内网）；隧道卡片显示「主机名 · 用户」，点名字跳会话 | ☐ |
| F5 | 控制台「关于」页 | 头部徽章与「项目信息 → 版本」都显示 **v1.5.0** | ☐ |
| F6 | 判活阈值 | 日志里 `Session heartbeat timeout: 4m0s (implant interval 1m0s, margin 4x + jitter grace 15s)` | ☐ |

---

## G. 本版**没做**的（验收时跳过，别当 bug）

| 项目 | 计划 |
|---|---|
| 🚫 终端输出历史持久化 / 清理（#21-3） | v1.5.1 |
| 🚫 副驾驶多会话持久化 / 清理（#21-4） | v1.5.1 |
| 🚫 轮询模式 Shell 的"延迟提示"UI 文案 | v1.5.1（A6 先保证能用） |
| 🚫 C2-Agent 的图 / planner / worker / guard（`docs/SOLUTION-v1.5.md` B 轨） | v1.6.0 |
| 🚫 免杀 Tier 1/2（导入表瘦身、间接 syscall、ETW/AMSI、sleep 混淆） | v1.5.1 / v1.6.0 |
| 🚫 默认档位改成 light、默认交付 loader | 需你拍板（改动大，见 `docs/SOLUTION-v1.5.md` C3） |

---

## H. 回滚

任何一步不符合预期：停掉服务端，用上一版 `toserver.exe`（`release/release-zips/` 里 v1.4.3 包或你手上的旧 exe）替换回来即可；配置文件向后兼容（本版只**新增**了 `nullable` 字段，没有删除/重命名键）。

---

## P. C2-Agent（目标式自主执行）

> 前提：服务端有数据库（默认就有）。下面用 `X-API-Key` 或登录 JWT 都行。
> `BASE=http://<面板IP>:<api_port>`、`KEY=<server.yaml 的 api_keys 之一>`

| # | 操作 | 期望 | 状态 |
|---|---|---|---|
| P1 | `curl -X POST $BASE/api/v1/agentx/goals -H "X-API-Key: $KEY" -d '{"objective":"看看会话、最近任务和上线可达性"}'` | 返回 `{"goal_id":"goal-...","intents":N,"status":"running"}` | ☐ |
| P2 | `curl $BASE/api/v1/agentx/goals/{id}` | `intents` 里每条状态为 `done`（只读工具）；`evidence` 每条带 64 位 `sha256`；`facts` 有对应观察 | ☐ |
| P3 | `curl $BASE/api/v1/agentx/goals/{id}/report` | 返回 markdown：目标 / 意图表 / 事实列表 / 证据（带 sha256） | ☐ |
| P4 | 目标里写“给我出个载荷”（会需要 payload_build） | 该意图状态为 **skipped**，说明“需要人审批”，**不会**自动编译 | ☐ |
| P5 | `curl -X POST $BASE/api/v1/agentx/goals/{id}/cancel` | 状态变 `cancelled`；已执行的证据不丢 | ☐ |
| P7 | 目标写“给我出个 linux 载荷”，等只读意图跑完后，对 `payload_build` 那条 skipped 意图调 `approve`（`{"allow":true}`） | 返回 `approved`；随后该意图变为 running→done（构建需数十秒），证据里出现 `payload_build` 的 sha256；若调 `allow:false` 则永久 skipped | ☐ |
| P8 | 打开控制台左侧「C2-Agent」页 | 能下达目标、看到目标列表与意图表；skipped 行有 ✔/✘ 按钮（批准后自动继续）；能点「生成报告」看到 markdown | ☐ |
| P6 | 断开 LLM（清空 ai.base_url）后再下 P1 | 仍能跑完确定性的 3 条意图（不依赖 LLM） | ☐ |

## 验收记录（你填）

| 组 | 通过项 / 总项 | 备注 |
|---|---|---|
| A 监听器 | /6 | |
| B DLL | /4 | |
| C 工具链报错 | /3 | |
| D Agent 稳定性 | /3 | |
| E 免杀自查 | /4 | |
| F 回归 | /6 | |

---

## I–K. 附：终端历史与副驾驶多会话

## I. 终端输出历史（issue #21-3）

| # | 操作 | 期望 | 状态 |
|---|---|---|---|
| I1 | 打开某会话 → Shell 标签，执行几条命令产生输出 | 正常输出（与之前一致） | ☐ |
| I2 | 切到别的菜单（比如会话列表）再切回该会话的 Shell | 之前的输出**还在**，顶部有一行灰字 `[已恢复上次输出历史，点"清空"可删除]` | ☐ |
| I3 | 刷新整个页面（F5）后回到同一个会话 Shell | 输出仍然恢复（存在浏览器本地） | ☐ |
| I4 | 点 Shell 工具条上的「清空」 | 屏幕清空；再刷新页面也不会把历史带回来 | ☐ |
| I5 | 换另一台会话的 Shell | 输出互不串（每个会话一个历史，key = `toshell-term:<session_id>`） | ☐ |
| I6 | 左侧「终端」页（终端侧栏）对同一会话 | 与 I2/I3 一致（同一个 key） | ☐ |

> 说明：历史存的是**最近 400 KB** 的输出（超出丢最早的），只在本机浏览器里，不上传服务端。

## J. 副驾驶多会话（issue #21-4）

| # | 操作 | 期望 | 状态 |
|---|---|---|---|
| J1 | 进 Copilot 页，左栏出现「对话记录」区块 | 首次为空，显示「暂无已保存对话」 | ☐ |
| J2 | 跟 AI 聊两轮，点「保存当前对话」 | 左栏出现一条（标题取第一句用户输入前 40 字），时间是最新 | ☐ |
| J3 | 点「新建」，再聊另一件事并保存 | 左栏两条；标题能区分 | ☐ |
| J4 | 点第一条的标题 | 聊天区**载入**那次的完整消息（含工具调用痕迹）；再发新消息继续同一会话 | ☐ |
| J5 | 保存同一会话第二次 | 不会新增第二条（按 id 覆盖），左栏时间更新 | ☐ |
| J6 | 点某条右边的 `×` | 该条消失；如果删的是当前会话，聊天区同时清空 | ☐ |
| J7 | 重启服务端后再进 Copilot | 之前保存的对话仍在（落库 `copilot_conversations`） | ☐ |
| J8 | 无数据库部署（把 `database.path` 指向不可写目录） | 左栏显示「服务端未启用会话持久化」，但**聊天功能不受影响** | ☐ |

## K. 复验（回归，确认没改坏）

| # | 操作 | 期望 | 状态 |
|---|---|---|---|
| K1 | v1.5.0 清单 A 组（监听器按协议启动） | 仍通过 | ☐ |
| K2 | v1.5.0 清单 B/C 组（DLL 报错分类、工具链 400） | 仍通过 | ☐ |
| K3 | v1.5.0 清单 E 组（`evasion_selfcheck`、garble 默认开） | 仍通过 | ☐ |
| K4 | 控制台「关于」页 | 头部与「项目信息 → 版本」都是 **v1.5.1** | ☐ |

## L. 仍未做（不在本版范围）

| 项目 | 计划 |
|---|---|
| 🚫 轮询模式 Shell 的"延迟 ~1s"UI 文案（功能已可用，提示文案待补） | v1.5.2 |
| 🚫 C2-Agent：战场图/行动图、planner/worker/guard、trace 检索（`docs/SOLUTION-v1.5.md` B 轨） | v1.6.0 |
| 🚫 免杀 Tier 1/2：导入表瘦身、间接 syscall、ETW/AMSI、sleep 混淆、默认交付 loader | v1.6.0 |
| 🚫 Agent 工具面补齐（payload_build / 批量下发 / 可达性诊断等，见 `docs/AGENT-PLAN.md` L1） | v1.6.0 |

## 验收记录

| 组 | 通过项 / 总项 | 备注 |
|---|---|---|
| I 终端历史 | /6 | |
| J 副驾驶多会话 | /8 | |
| K 回归 | /4 | |

---

## M–O. 附：Agent 工具与免杀默认档位

## M. Agent 工具（`payload_build` / `reachability_diag`）

> 前提：`ai.base_url / api_key / model` 已配好；`ai.consent_policy` 默认 `graded`（danger 工具需要点"允许"）。

| # | 操作 | 期望 | 状态 |
|---|---|---|---|
| M1 | 在 Copilot 里说：`给 192.168.1.28 的 8080 出个 linux amd64 的 light 载荷` | 弹出**审批**（payload_build 属 danger）→ 允许后返回：`id` / `size` / `sha256` / `download_url`，若托管开启还会有 `hosted_url` | ☐ |
| M2 | 打开「载荷」页 | 能看到 M1 生成的那条记录（同名、同大小、sha256 一致） | ☐ |
| M3 | 点下载 / 用 `hosted_url` 下载 | 文件可下载，大小与 sha256 与 M1 一致 | ☐ |
| M4 | 说：`为什么目标不上线？` | AI 调用 `reachability_diag`（**只读，不弹审批**），回答里能指出具体问题（例如没配 public_host / 协议与实际监听器不一致 / TLS 没证书） | ☐ |
| M5 | 故意把 `listener.public_host` 清空后重启，再问一次 M4 | `findings` 里出现"未配 public_host"；`ok=false` | ☐ |
| M7 | 说：`给这三台一起跑 whoami`（先用 session_list 拿 id） | AI 调 `sessions_bulk_command`（danger，需审批），返回 `total/succeeded` 与逐会话 `task_id`；单个会话失败不影响其它 | ☐ |
| M8 | 说：`把刚才跑 whoami 的结果找出来` | AI 调 `task_history`（read，免审批，`keyword=whoami`），列出 task_id/状态/退出码/输出摘要 | ☐ |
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
| C2-Agent M2/M3：并发 worker、人工审批回路、trace 检索与多目标编排 | v1.6.0 |
| 免杀 Tier 1/2：导入表瘦身、间接 syscall、ETW/AMSI、sleep 混淆、默认交付 loader | v1.6.0 |
| Agent 工具第三批：`shell_*`、`module_exec`、`evidence_collect`、`report_generate` | v1.6.0 |
| 轮询 Shell 的延迟提示文案 | v1.5.3 |

## 验收记录

| 组 | 通过项 / 总项 | 备注 |
|---|---|---|
| M Agent 工具 | /6 | |
| N 免杀默认 | /5 | |
| O 回归 | /3 | |
