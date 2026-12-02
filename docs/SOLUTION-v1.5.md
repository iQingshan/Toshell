# 整体解决方案（v1.5 主线）：issue 收口 + C2-Agent + 免杀基线

> 三件事的定位：**A 先修 issue（挡住用户）→ B 把副驾驶升级成 C2-Agent（差异化）→ C 把默认产物的免杀基线拉起来（决定能不能用）**。
> C 是持续项，但"默认档位重定"必须在 A 之后立刻做，否则新版一上线还是会被查杀。

---

## 0. 一页总览

| 轨道 | 内容 | 工期 | 出口条件 |
|---|---|---|---|
| **A. Issue 收口** | #20（DLL 生成异常）+ #21（CDN/TLS、轮询 Shell、终端历史、副驾驶持久化、Agent 打挂服务端） | 3–4 天 | 5 条全部有复现→修复→回归用例 |
| **B. C2-Agent** | 副驾驶 → planner/worker/guard + 战场图/行动图 + 证据链（参考 ARTEX 的 agent 流程） | 2–3 周（分 3 期） | 3 条杀手链路一次成功率 ≥80%，证据完整率 100% |
| **C. 免杀基线** | 默认档位重定 + 静态/动态加固 + 自查表与打分板 | Tier0 3 天 / Tier1 5 天 / Tier2 5 天 | 默认产物过公共 YARA 子集 + Defender 静态；有可复现的检出率记录 |

---

## A. Issue 收口

### A1. #20 `dll 生成异常`（Go 植入端）

**代码事实**：`format=dll` 走的是 **c-shared + mingw**（`builder.go:707-726` 注释明确写了 v1.3.5 之前是"改名的 EXE"），需要 **CGO + 对应架构的 mingw**（`dll.go` 的 `compileSharedLibrary`），并且要过 `ValidateDLLExport`。

**最可能的四种原因（按概率）**：
1. 机器上只有 32 位 mingw（`mingw32`），请求 amd64 → 链接失败或架构不符；
2. `CGO_ENABLED=0`（或服务端环境里被设死）→ c-shared 编译直接失败；
3. gcc 探测到了但不是 mingw 三元组（cygwin/clang）→ 链接阶段报一堆 undefined；
4. `dll_export` 名字非法（含空格/符号）→ 构建前置校验就返回。

**修法**
- 构建前**前置体检**：`gcc -dumpmachine` 校验三元组与目标 arch 匹配；失败直接 400 + 中文原因 + 修复指引（`pacman -S mingw-w64-x86_64-gcc` 或配 `builder.mingw_gcc_path`），不再让它跑到链接阶段炸。
- 构建日志与响应带上：gcc 路径 / 三元组 / CGO 状态 / `-buildmode=c-shared` 参数。
- 产物校验：读回 PE 头确认 `IMAGE_FILE_DLL` 置位 + 导出表里有 `dll_export`；不满足直接判失败（不允许"改了扩展名的 EXE"）。
- 回归：CI（windows runner + 安装 mingw）加一条 `format=dll` 构建用例，断言上面两项。

**验收**：无 mingw 环境返回可执行的中文指引（不是堆栈）；有 mingw 环境产物可被 rundll32 加载并导出函数。

### A2. #21 五条

| # | 现象 | 根因（代码事实） | 修法 |
|---|---|---|---|
| 1 | CDN+HTTPS(8443) 证书不生效，只有 CDN+HTTP 能用；TCP 监听时浏览器能看到证书 | 监听器端口**由 TCP 监听器先绑**（`main.go` 里 TCP 先 Start，成功就跳过 HTTP），HTTP/TLS 监听器根本没起来 → 当然没有证书 | 按 `listener.protocol` **只启一个**：`tcp` → TCP；`http/https/ws/mqtt` → 对应 HTTP 系监听器。启动日志与 `/api/v1/health` 回显"实际监听类型 + 证书指纹"；双栈需求改"两个监听器不同端口" |
| 2 | 交互式 Shell 在 http 轮询下一直"连接中"，只有 TCP 能用 | 面板 shell 走 **WS 长连接**，轮询模式没有 WS 通道 | 轮询模式加 **shell over polling**：命令队列 + 分块输出（seq + ack）+ 1s 轮询；UI 标注"轮询模式（延迟 ~1s）"，TCP/WS 行为不变 |
| 3 | 终端输出切菜单/刷新后清空 | 输出只存前端内存 state | 服务端 per-session 环形缓冲（默认 2 万行，可配）+ 前端 localStorage 双写；加"清空/导出 txt"按钮 |
| 4 | 副驾驶没有会话持久化/多会话 | 只有单次 run 的 Messages | 新增 `copilot_conversations` / `copilot_messages`（SQLite）+ 会话列表/重命名/删除/切换；无库时 localStorage 兜底 |
| 5 | AI 操作时有概率把服务端打挂 | agent 相关 goroutine 里缺统一 panic 边界（工具实现里的空指针/越界会直接 kill 进程） | ① 每个工具调用包 `recover` → 结构化错误（trace_id + 工具名 + 参数摘要）；② SSE/WS 写入 goroutine、任务桥、playbook 全部加 recover；③ 进程级 `signal`/panic 兜底只记日志不退出（可选开关）；④ 加"注入 panic 的假工具"回归用例 |

**验收**：#21 五条各有回归用例；服务端在 100 次带异常工具调用的压测下不退出。

---

## B. 副驾驶 → C2-Agent（参考 ARTEX 的流程与规划）

参考对象：ARTEX 是"**planner + N worker + guard**，事件驱动地在一张图上推进"的自主渗透框架（Go 单二进制 + Next.js 控制台 + PostgreSQL，31 个图/报告类工具，双图：探索图 `goal/intent/fact/finding/hint` + 全局资产图 `domain/ip/service/app/endpoint`，每次写回唤醒 planner，guard 三级：规则 → LLM judge → 人工）。
来源：[RuoJi6/ARTEX](https://github.com/RuoJi6/ARTEX) · [ARTEX.sh 机制说明](https://www.artex.sh/how-it-works)

**我们要照搬的是"流程与结构"，不是它的 Web 渗透场景** —— C2 的场景是"上线 → 提权 → 横向 → 取证"，所以图的节点类型不同。

### B1. 借鉴映射（ARTEX 机制 → ToShell 的 C2 版）

| ARTEX 机制 | 我们怎么做（C2 场景） |
|---|---|
| planner 在"图变化"时醒来（~800ms 去抖），读 coverage/scope，派发 intent | **同一个模式**：`agent_events` 变化 → planner 去抖唤醒；读"未覆盖主机/未提权会话/未取证目标"，派发 `intent` |
| intent 绑 asset（域名/IP/服务） | intent 绑 **session / host / credential / 内网资产**（`session_id + host_id`） |
| 默认 3 个 worker，各自领 1 个 intent，跑工具后写回 | 默认 **2 个 worker**（同一会话加锁，避免两个 worker 抢同一台），写回事实与证据 |
| 双图：探索图 + 全局资产图 | **战场图**（会话/主机/凭据/内网资产/监听器/载荷）+ **行动图**（goal/intent/fact/evidence/timeline） |
| facts/findings 带 evidence 与流量记录 | **证据链**：任务输出、截图、文件（含 hash）、凭据（脱敏）都挂到 evidence 节点，可导出报告 |
| guard：规则 → LLM judge → 人工 | 复用现有 `graded/all/off` + `LevelRead/Confirm/Danger`；补 **规则引擎**（路径/命令黑名单、目标白名单）与 **dry-run 预览** |
| recording proxy 作为证据 | 不需要代理：**任务回执 + 截屏 + 文件 hash** 就是证据；关键动作额外存"命令原文 + 回执原文" |
| 5 层重试（connect / empty / replay / breaker / intent 重跑）+ 模型池故障转移 | 采纳：模型池（多 profile 顺序失败转移）+ 工具级重试分类 + 熔断 |
| `search_all_worker_traces(q)` 检索历史轨迹 | `trace_search` 工具：按关键字检索本 run/跨 run 的工具调用与结果 |
| steer：聊天 / hint / 暂停 worker / side question | 采纳：`add_hint`、暂停/继续 worker、`/btw` 侧问（不打断主链） |
| MCP 对外 | 已有：把内置注册表导出成 MCP 工具（同源、按等级过滤） |

### B2. 进程与数据结构

```
内部包：internal/server/agentx/
  graph.go     战场图 + 行动图（SQLite 表：goals / intents / facts / evidence / traces / hosts）
  planner.go   唯一能创建 intent 的角色；todolist 跨唤醒保持顺序；预算与 scope 检查
  worker.go    领 intent → 调工具（经 guard）→ 写回事实/证据 → 结束（默认 1200s 上限）
  guard.go     规则引擎 → 风险等级 → 人工审批（dry-run 可看"将要下发什么"）
  evidence.go  证据落库（文本/文件/截图，带 sha256 与来源 trace_id）
  trace.go     每次工具调用一条（参数摘要 + 结果句柄 + 耗时 + 重试次数）
```

### B3. 工具面（在 AGENT-PLAN 的 L1 基础上补"图工具"）

- 图：`graph_overview` `add_intent` `prove_goal` `record_fact` `list_facts` `record_evidence` `list_evidence` `trace_search`
- C2 动作：`payload_build` `payload_one_liner` `listener_list/update` `sessions_bulk_command` `shell_*` `file_*` `module_exec` `tunnel_list` `credentials_*` `screenshot` `reachability_diag` `report_generate`
- 关键约束：**所有写操作先干跑（dry-run）**，把"要下发的命令/任务类型/目标"回给人看，确认后才真跑（危险等级默认 confirm/danger）。

### B4. 里程碑

| 期 | 交付 | 验收 |
|---|---|---|
| **M1（1 周）** | 图 + planner + worker + guard；3 条工具（`payload_build`/`sessions_bulk_command`/`reachability_diag`）；多会话 UI | 一句话"给 10.0.0.0/24 里三台上线并拿 whoami" 能自己拆 intent 并跑完；重复下发 0 次 |
| **M2（1 周）** | 证据链 + trace_search + 报告生成 + 5 层重试/模型池 | 一次行动自动产出报告（含证据 hash）；模型 429 时自动切换不掉链 |
| **M3（1 周）** | steer（hint/暂停/btw）、多会话持久化、交互四区改造 | 操作员盲测点击次数 −50%；plan 可取消/重跑单步 |

### B5. 边界

- 不自动跨越 scope（白名单外直接拒 + 说明）；不自动执行 danger 级动作（永远要人确认）；证据带 hash 防篡改。
- planner 必须有预算/步数/并发上限与去抖，防止"自己跑飞"。

---

## C. 免杀基线（默认产物不再"出厂即被查杀"）

### C1. 现状（代码事实，别重复造轮子）

已经有的静态降特征（默认就生效或可开）：
- **Go 指纹擦除**：`harden.go` 擦 `Go build ID:` 魔数与 `go1.x` 版本串（原地置零、幂等）；
- **模板字符串 XOR 混淆**：`implant_obfuscate.go`（C2 地址、注册表键、ETW/API 名）；
- **PE 资源注入**（`patch_resources.go`：RT_VERSION/RT_ICON）、**段表处理**（`pe_sections.go`）、**代码签名接线**（`sign.go`）、**shellcode / loader**、**IAT 层退出调用改写**（内存执行加固）；
- 可选：garble / UPX / evasion_scan。

**默认值（关键）**：`profile=full`、`garble=false`、`upx=false`、`evasion_scan=false`、**不注入资源**、**不签名**。
→ 出厂产物 = 未签名 + full 大体积 + Go 特征（部分已擦）+ 无版本信息。**这就是"默认被查杀"的直接原因。**

### C2. 默认被查杀的 5 个主因（按命中概率）

1. **未签名 PE**（360/电脑管家在进程创建阶段就拒）；
2. **体积与 Go 特征**（full 档 5–6 MB，`pclntab`/`buildinfo` 残留特征、section 名 `.text/.rdata` 标准布局）；
3. **静态字符串与导入表**（`os/exec`、`syscall`、`net` 的 API 名虽然部分混淆，但导入表仍在）；
4. **交付形态是裸 PE**（首阶段直接落地 exe，落地路径/命令行/临时目录都是特征）；
5. **行为**：`cmd.exe /c`、固定 UA、定时心跳、落地目录固定。

### C3. 改造清单（按"性价比"排序）

**Tier 0 — 档位重定（3 天，立刻见效）**
- 默认 `profile=light` 出首阶段（2.9 MB → 1.5 MB 量级），二阶段用 `exec_module` 载入；
- 默认注入**中性 PE 资源预设**（公司/产品/版本/图标），时间戳随机；
- `garble` 可用时**默认开启**（`-literals`，字符串全量加密）；
- 构建统一加 `-trimpath`、`-ldflags "-s -w"`，并**删除 buildinfo 段**（不是只清零）；
- **UPX 默认关闭**（UPX 头本身就是强特征），保留手动；
- 默认交付 **shellcode/loader 或 DLL 侧载**，裸 EXE 作为"快速验证"选项。

**Tier 1 — 静态加固（5 天）**
- 导入表瘦身（去掉未用的 `os/exec` 等导入）、syscall 号动态解析；
- 彻底移除 `pclntab`/`moduledata` 可识别特征与函数名（garble 之外再做一遍 section 改名）；
- PE 头细节：`TimeDateStamp` 随机、`CheckSum` 重算、Rich header 处理、`.reloc` 保留策略、图标/版本资源一致性；
- 签名接线落地：自签 + 目标机信任链文档；有商业证书则默认签名。

**Tier 2 — 动态/内存（5 天）**
- 内存执行：ETW/AMSI 处理（针对 .NET/PS 子进程）、ntdll unhook、间接 syscall（Windows 侧，按需编译）；
- 配置块加密 + 心跳抖动 + 落地路径随机 + 任务执行改 `CreateProcess` 直调（不走 cmd）；
- 提权/横向动作全部走"能力模块按需加载"，首阶段不带这些字符串。

**Tier 3 — 验证体系（与上面并行）**
- 构建产物附带 **免杀自查表**：本次应用了哪些层（擦除项、资源、签名、garble、loader）+ 命中哪些内置 YARA 规则；
- 内置 **YARA 自检**（公共规则子集，离线跑）；
- 可选 **VirusTotal API**（用户填 key）：记录每次构建的检出数与报告链接，形成 scoreboard；
- 目标机侧：Windows Defender / 360 的静态+动态记录表（人工执行，写成 checklist）。

### C4. 验收（可度量，不吹"绝对免杀"）

| 指标 | 目标 |
|---|---|
| 内置 YARA 规则子集命中数 | 默认档从"多条"降到 **0–1 条**（记录具体规则名） |
| Defender 静态扫描（`MpCmdRun -Scan`） | 默认档 **不报**（当前会被报） |
| 体积 | 首阶段 light ≤ 1.6 MB（现状 full 5–6 MB） |
| 交付形态 | 默认产出 loader/DLL 侧载，裸 EXE 仅为验证选项 |
| 记录 | 每个版本留"检出率前后对比 + 具体规则"表 |

> 明确不承诺：不保证过任何一家 AV、不保证不被行为沙箱发现。只承诺"默认档位合理 + 每一步可度量 + 命中项可解释"。

---

## D. 排期（建议）

| 周 | 内容 | 产出 |
|---|---|---|
| W1 | A1+A2 全部修完；免杀 Tier 0 落地 | v1.4.4 补丁包（issues 收口 + 默认档位重定） |
| W2–W3 | C2-Agent M1/M2（图 + planner/worker/guard + 三条杀手链路 + 证据链） | v1.5.0-alpha（内测） |
| W4 | M3 交互四区 + Tier 1 静态加固 | v1.5.0 |
| W5 | Tier 2 动态 + scoreboard + 文档 | v1.5.1 |

---

## E. 风险与前提

1. **改监听器启动策略**（A2-1）是行为变更：同时要 `tcp` 和 `http` 的部署需要改用"两个监听器 + 两个端口"，CHANGELOG 必须写清。
2. **Agent 打挂服务端**（A2-5）根因可能是某个工具实现里的空指针；加 recover 是兜底，仍要按 trace 找真因。
3. **免杀**：Tier 0/1 大多是"构建参数与后处理"，风险低；Tier 2 的 ETW/AMSI/unhook 只在 Windows 生效，需按 tag 编译，避免影响其他平台。
4. **C2-Agent**：planner 循环必须有限流（步数/预算/并发/去抖），否则会自己跑飞烧 token。
