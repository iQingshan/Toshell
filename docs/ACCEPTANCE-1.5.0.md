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

## 验收记录（你填）

| 组 | 通过项 / 总项 | 备注 |
|---|---|---|
| A 监听器 | /6 | |
| B DLL | /4 | |
| C 工具链报错 | /3 | |
| D Agent 稳定性 | /3 | |
| E 免杀自查 | /4 | |
| F 回归 | /6 | |
