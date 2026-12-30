# 更新日志 / Changelog

本项目采用 [语义化版本](https://semver.org/lang/zh-CN/)。所有值得注意的改动都会记录在本文件。
后续优化方向（含驱动能力分档、内存执行加固、屏幕流跨平台、平台工具库与远程加载型红队能力等）见 [ROADMAP.md](ROADMAP.md)。

## [v1.5.1] - 2026-12-30（issue #22/#23/#24/#25 修复）

**一句话**：把 GitHub 上四个 open issue 一次修完 —— C 植入端支持小体积 shellcode、大文件传输不再堵通道且落盘可见、Shell 交互对齐 PTY 语义、副驾驶可按历史滚动；版本号 1.5.1，6 平台发布包同步重出。

**四个 open issue 修复（v1.5.1）**

**#22 载荷生成：C 植入端支持 shellcode + 体积**
- `buildCExecutable` 放开 `shellcode` / `shellcode_bin` 交付：C 模板按 exe 编译后经 donut 转 shellcode，
  回连地址/密钥用的是编译期内嵌值（读不到尾部配置块也能上线）；shellcode 不签名、不注资源。
- 构建页：语言选 C 时输出格式列出 exe / shellcode(Hex) / shellcode(.bin) / raw（不再有 dll）。
- 实测（windows/amd64）：C exe 51,956 B → C `shellcode_bin` 79,172 B（Hex 文本 158,344 字符），
  对比 Go `shellcode_bin` 2,974,544 B，**约 1/37 体积**。
- 附带修复：msys2 的 mingw64 gcc 的 `cc1.exe` 依赖同目录 DLL，服务端 PATH 没有 msys bin 时会
  以 STATUS_DLL_NOT_FOUND 静默退出（`C build failed: exit status 1, output:` 为空）。现在构建时把
  gcc 所在目录前置进子进程 PATH（`withPathPrefix`），不再要求服务端运行环境预置 msys PATH。

**#23 大文件传输：不再堵通道 + 落盘可观测**
- 载荷端：HTTP 轮询通道也走分层调度（`dispatchTask`）——`file_download/file_upload` 等重活进独立
  goroutine + 并发闸，轮询循环只做心跳/任务/下行帧；此前 300MB 下载会把心跳、Shell、文件列表整段堵死。
- 传输类任务超时由 180s 放宽到 **30 分钟**（`transferExecTimeout`），不再出现"任务已超时、后台还在传"；
  分块 1MB → **512KB**，发送前做写队列背压（`drainWriteQueue`），心跳/Shell 帧可优先出队。
- 服务端直传落盘完成后，额外**硬链接一份原始文件名**到 `data/transfers/<sessionID>/<原始文件名>`
  （不额外占磁盘），`.meta` 增加 `saved_path`；下载接口仍按 transfer_id 工作，向下兼容。
- 行动时间线：`file_download` 直传任务完成后直接显示「已保存到服务器 `data/transfers/<会话>/<文件>`（大小）」
  并提供「下载到本机」按钮（此前只显示 exit=0，不知道文件在哪）。
- 实测：HTTP 轮询载荷下载 6MB（12 块）→ 任务 completed/exit 0、会话保持 active、
  `data/transfers/<sid>/big-test.bin` 与 `.meta(saved_path)` 均出现。

**#24 Shell 交互（Linux PTY 回显 / 提示横幅 / 复制 / 切会话）**
- 终端输入改为**远端回显优先**：服务端新增 `\x00MODE\x00` 控制帧告知该会话是 remote-echo（Linux/macOS PTY）
  还是 local-echo（Windows cmd 管道）。remote-echo 下前端**原样透传所有按键**（含 `\r`、ESC 序列、Tab、Ctrl+C），
  去掉了本地行缓冲与手动 `\r\n` —— 修复"命令打印两遍 + 多一次回车 + 方向键/历史命令错乱 + 每键等往返"。
- 15 秒无回显提示改为 `\x00HINT\x00` 控制帧 → 前端渲染为终端上方横幅（收到真实输出自动收起），
  不再写进终端输出流、不进入可复制的历史。
- Shell 输出队列 100 → 2048 帧，发送改带 2s 超时（`DispatchShellOutput` 每 handler 独立 goroutine），不再一满就丢输出。
- 复制/粘贴/导出：`Ctrl+Shift+C` / `Ctrl+Insert` 复制选区（http 非安全上下文回退 `execCommand`）、
  `Ctrl+Shift+A` 全选、`Ctrl+Shift+V` / `Shift+Insert` 走 xterm 原生粘贴；工具栏新增「复制选区」「导出历史(.log)」；
  选区背景改半透明（不再像蒙层盖字）。
- 切会话串台：`SessionDetail` 与 `Shell` 页的 `TerminalComponent` 加 `key={sessionId}`，切会话即重建终端与 WS。

**#25 AI 副驾驶滚动**
- 去掉 `[messages, busy]` 每次变化就 `scrollIntoView({behavior:'smooth'})` 的强制贴底；
  改为记录"是否贴近底部"——只有用户停在底部才自动跟随，上滚查看历史后不再被拽回，
  流式输出用 rAF 节流直接设 `scrollTop`（无平滑动画卡顿），并出现「↓ 回到底部」按钮。
- 实测：`web` tsc/vite 构建通过；新增/更新单测见 `internal/server/listener/transfer_filename_test.go`、
  `internal/server/builder/toolchain_path_test.go`；Go 侧 `go test ./internal/server/...` 全绿。

**说明**：v1.5.1 在 v1.5.0 基础上只做修复与体验优化，协议帧 / 加密格式未变；v1.5.0 的全部内容见下方。

## [v1.5.0] - 2026-12-02（issue #20/#21 收口 + 监听器修正 + Agent 工具 + 免杀基线）

**一句话**：把 GitHub 上两个 open issue（#20 / #21）收掉，叠加监听器启动面收敛、AI 副驾驶工具面扩充与免杀基线第一步（自查表 + 工具链报错）；协议帧与载荷模板**未改动**，版本号仍为 1.5.0。

**监听器（issue #21 根因）**
- 按 `listener.protocol` **只启动对应的监听器**：旧行为固定"TCP 先绑、成功就跳过 HTTP"，导致 `protocol=http/https` 时 HTTP 监听器从未启动 —— 这正是"CDN+HTTPS 看不到证书"与"轮询模式下交互式 Shell 一直连接中"的共同原因。
- `GET /api/v1/health` 新增 `listener` 段：`serving`（tcp/http/https）、`tls`、`cert_fingerprint`，排查证书问题不用再猜。
- **默认监听器记录随配置自愈**：`registerDefaultListener` 命中已有行时同步 `type / protocol / bind_addr / bind_port / public_addr`（旧逻辑只改 status），因此把 `listener.protocol` 从 http 改回 tcp 后，监听器页不再残留 `http://<public_host>:<port>` 的过期行。

**工具链与 DLL（issue #20）**
- 构建失败分类：工具链/参数类（mingw/gcc/CGO/不支持/garble/upx）返回 **400 + 原因**，不再是 500"服务器故障"。
- DLL 产物后校验：编译完立即检查 `IMAGE_FILE_DLL` 与导出表里的目标函数，不满足直接报错（不允许"改了扩展名的 EXE"）。

**Agent 安全**
- 工具调用入口（AI 副驾驶 + MCP 共用）加 **panic 隔离**：单个工具崩溃只会变成一条带工具名的中文错误，不再把整个服务端带走（issue #21-5）。

**免杀自查（Tier 0 第一步）**
- 构建响应新增 `evasion_selfcheck`：如实列出档位、Go 指纹擦除、字符串混淆、garble/UPX、PE 资源、签名状态，不做承诺只回答"做了什么"。
- 构建页的免杀开关**全部默认不勾选**（garble / UPX / 反沙箱扫描 / BOF / 签名 / 内存模块），需要时手动开；
  勾选后 `evasion_selfcheck` 会如实反映实际生效情况。

**AI 副驾驶增强（v1.5.0）**
- 工具面补齐并**开放给副驾驶**：`payload_build`（一句话出载荷，danger 需审批）、`sessions_bulk_command`（多机下发）、
  `task_history`（按会话/关键字回查历史任务与输出摘要）、`reachability_diag`（只读自检"为什么不上线"）。
- 提示词新增使用规则：要载荷用 payload_build（不是拼 go build）；多机用 bulk 并按成功/失败分组汇报；
  要证据用 task_history（全文用 result_read 回读）；不上线先跑 reachability_diag 并把 findings 原文转述。
- 工具 schema 全部由 `mcp.ToolDef` 注册表生成（不再有第三份手写元数据），新增工具自动进 AI 与对外 MCP。

**本轮补充修复（同日，仍为 v1.5.0）**
- **左侧「终端」页输出历史**：按会话存 localStorage（`toshell-term-page:<session_id>`，最近 300 条），
  切菜单/刷新/重连后自动回填；「清空」同时删本地历史；写入绑定“消息所属会话”，防跨会话串台。
- **副驾驶审批弹窗自动关闭**：弹窗只在 run=awaiting_consent 时有意义。新增看门狗——弹窗打开期间每 3s 查一次 run 状态，
  一旦不是 awaiting_consent 就自动关闭并收尾；SSE final / 新一轮发送 / 连续 3 次查询失败也都会关闭，不再永久挡住页面。
- **前端卡顿**：副驾驶流式增量 60ms 批量写入；markdown 解析加 80 条 LRU 缓存；仪表盘关图表动画；
  仪表盘/会话列表/副驾驶的定时轮询在后台标签页暂停。
- **release 目录同步**：README/USAGE/`configs/server.yaml.example` 与仓库一致，删掉重建备份 `toserver.exe~`。
  `release/configs/server.yaml.example` 补齐为 `payload_host_enabled: false` / `payload_host_port: 0` / `protocol: tcp`（此前仍是 `true`，
  拿示例配置起服务会多拉起一个载荷托管 HTTP 端口）。

**HTTP 轮询模式交互提速（v1.5.0）**
- 载荷端改为**自适应轮询**：本次心跳拿到任务/下行帧（shell、隧道、文件指令）→ **300ms** 后再拉一次；
  空闲时指数退避，上限 `min(hbInterval, 10s)`（以前固定按 `implant.interval`，默认 60s 睡满）。
- 效果：交互命令从"等下一次心跳（最长 60s）"降到"亚秒级"；空闲心跳判活逻辑不变。
- 服务端无需改动；已在 linux/amd64 + http 载荷上实测可编译出包（7.5 MB，HTTP 200）。

**启动面收敛 + HTTP 交互式 Shell 修复（v1.5.0）**
- **启动只留一个 C2 监听器**：载荷托管改为**默认关闭**（`listener.payload_host_enabled: false`），
  不再默认额外起一个 HTTP 端口；要用托管再显式打开（`payload_host_port` 仍可指定）。
  `listener.protocol: tcp` 时启动只有 TCP；`http/https` 时只有 HTTP（带 TLS 时就是 HTTPS）。
- **HTTP 轮询下交互式 Shell 输出被丢弃（根因修复）**：载荷端 `sendPacket()` 缺少 HTTP 分支，
  `httpMode` 下 `writeQueue == nil` 直接 return false —— shell 输出全部静默丢弃，面板表现为"一直连接中"。
  现在 `sendPacket` 在 HTTP 模式走 POST；**需要重新生成 http 载荷**才生效。

**HTTPS 监听修复：配了 https 就必须真的走 TLS（v1.5.0 同日）**
- **根因**：`HTTPListener.Start()` 只在 `cert_file`、`key_file` **都非空**时才包 TLS，否则按明文起服务，
  日志照样打印 `HTTP polling listener started on http://…`。于是"protocol=https / tls_enabled=true 但没填证书"
  的部署实际是一个明文端口：`curl http://…` 一切正常，而按 `https://` 构建的载荷拿 TLS 握手打明文端口，
  永远上不了线（windows / linux 载荷都一样）。
- **修复 1**：协议是 https 或 `tls_enabled=true` 时必须真的提供 TLS；未配证书时**自动生成自签证书**
  （`data/tls/c2-selfsigned.crt|key`，RSA 2048、1 年、SAN 含 bind/public host 与本机名，已存在且未过期则复用），
  生成失败才让启动失败并报原因 —— 不再静默降级。
- **修复 2**：面板创建/编辑监听器时，`type=http` 分支以前**无条件把 protocol 改写成 `http`**，
  选 https 的监听器落库后变成 http；现在 https 原样保留，并自动置 `options.tls_enabled=true`、
  证书缺省继承全局 `listener.cert_file/key_file`。面板启动监听器同样按"协议是 https 就用 TLS"装配。
- **修复 3（可观测）**：日志新增 `TLS active: cert=… sha256=…`；`GET /api/v1/health` 的 `listener`
  段以**实际加载的证书**为准回显 `serving/tls/cert_fingerprint`；`reachability_diag` 增加一条明确结论：
  协议要求 TLS 但监听器未生效时直接指出"按 https 构建的载荷会握手失败"。
- **回归测试**：`TestHTTPSListenerEnabledWithoutCertFiles`（无证书时 https 必须能握手、明文必须 400/失败）、
  `TestHTTPSListenerUsesConfiguredCert`、`TestEnsureSelfSignedCertReused`；端到端实测：`protocol: https`
  + 无证书 + 自签 → 按 https 构建的 Windows 载荷 10s 内上线。

**副驾驶多会话（#21-4，同版补齐）**
- 服务端新增 `copilot_conversations` 表 + `GET/POST /api/v1/copilot/conversations`、`GET/DELETE /api/v1/copilot/conversations/{id}`（单会话消息体上限 2 MiB）。
- Copilot 左侧栏新增「对话记录」：保存当前对话 / 点标题载入 / 删除 / 新建；无库部署时显示“服务端未启用会话持久化”，不影响聊天。

**免杀默认档位（Tier 0 落地）**
- 未显式指定任何资源字段时，Windows 产物（exe/bin/dll）**默认套中性资源预设**，并默认 `resource_timestamp_mode=random`（不再跨样本同时间戳）。
- 显式写 `resource_preset: "off"` 可关掉；`evasion_selfcheck` 会如实显示“已注入”。

## [v1.4.3] - 2026-11-05（issue 集中处理）

**一句话**：把 GitHub 上 3 个 open issue（#14 / #15 / #16）一次做完，外加"离线检测阈值"放宽；通讯层与协议帧**未改动**。

**会话与列表**
- **#14 公网/内网 IP 分开显示**：会话列表的「内网IP」列改「IP（公网/内网）」两行 —— 第一行是服务端看到的对端地址（NAT 后通常是公网出口），第二行是植入端上报的本机网卡地址（多网卡 hover 看全量）；详情页同步标注「公网/对端 IP」「内网 IP」，搜索索引也带上内网 IP。修前表头写"内网IP"但渲染的其实是 `remote_addr`，误导过操作员。
- **#16 隧道显示归属会话**：`GET /api/v1/tunnels` 每项追加 `session_host / session_user / session_status / session_alive`（**只增不改**）；隧道卡片直接显示「主机名 · 用户」，点名字跳该会话详情，会话下线时标「会话已下线」。之前只能看到 `session_id` 前 16 位，会话一多就要逐个点开对。
- **#15d 会话详情面板记忆**：每个会话上次看的面板从 `sessionStorage` 改 `localStorage` —— 关浏览器再进来仍停在上次的面板（仍然按会话隔离，互不串）。

**文件上传（#15a-B）**
- **多选上传**：文件选择器支持多选，串行队列逐个传，每个文件独立进度条 + 状态（排队/上传中/推送/完成/失败 + 失败原因），失败不阻塞后面的文件。
- **断点续传**：`upload_id` 改由文件本身推导（名字+大小+mtime），新增 `GET /api/v1/sessions/{id}/files/upload/{upload_id}` 返回已收字节数；前端开始前先查一次，从断点续传，单分片失败自动重试 3 次。修前 `upload_id` 每次随机，断了只能从头传。

**载荷下载地址（#15b-B）**
- 新增**载荷托管**：`listener.payload_host_enabled`（默认开）后，载荷由**独立只读端口**下发，地址形如 `http://<public_host>:<payload_host_port>/s/<token>/build-xxx.exe` —— 命令行与目标机日志里不再出现面板端口和 `/api/v1/implant/payload/`；其它路径回拟态诱饵页。
- `token = HMAC-SHA256(listener.encryption_key, "payload:"+构建ID)` 前 12 位：由构建 ID 决定，**永久稳定、可重复下载**，服务端重启后一致，不落库；密钥为空时自动退回面板地址。
- 一条命令上线（含载荷列表「重新生成命令」）优先用托管地址；`listener.payload_host_prefix` 可改成 `static/assets/dl` 之类的伪静态目录；`listener.payload_url_ttl` 默认 0（永久），设成非 0 才按创建时间过期（410）。
- 新增 `listener.payload_host_port`：托管起在**独立只读端口**（默认 0 = 自动取 `listener.port + 1`），因此**不依赖** HTTP 轮询监听器（C2 端口是 TCP/HTTP 互斥的，TCP 部署下也能用）。绑定失败只 WARN 并回退面板地址。
- 面板原来的 `/api/v1/implants/stored/{id}` 保留可用；两者走同一套目录边界校验，不新增文件读面。
- 一条命令上线响应里的 `one_liner_host / one_liner_base` 在启用托管时回填为托管主机:端口，避免"命令里是托管地址、提示里却是面板地址"的错位。
- 托管**不依赖** HTTP 轮询监听器：C2 端口 TCP/HTTP 互斥，TCP 部署下那个端口只说 TSHL 帧，所以托管单独占一个只读端口；只有「开关关掉」或「端口绑定失败」时才回退面板地址（`payload_host_enabled: false` 可回到老行为）。

**稳定性**
- **离线检测阈值放宽**：`MarginFactor` 3 → 4（默认 60s 心跳下 180s → 240s），并新增固定抖动容差 `OfflineJitterGrace = 15s`。针对 issue 里"同环境 vshell 在线、toshell 显示掉线"的抖动：一次心跳迟到 + 一次调度抖动不再直接翻成离线。

**验证**
- `go build ./...` 通过；`tsc -b` 通过；本地打包 `release/toserver.exe`（windows/amd64）供真机验证。
- 通讯协议、帧格式、载荷模板**未改动**，已上线主机不需要重新下发。

## [v1.4.2] - 2026-10-25（安全修复 + 可用性）

**一句话**：按第三方审计修掉 **4 High + 9 Medium + 3 Low**（复审计后再修 5 项），同版把"凭据采集"整条链路重做。有 **3 处破坏性变更**。

**安全（审计 + 复审计）**
- **路径穿越**（H2/H3/H4/M9）：载荷名/插件名收敛为"纯文件名 + 后缀白名单 + 目录边界断言"，插件写盘改"临时文件 + rename"；修前**认证后可读任意文件（含 `jwt_key`、协议密钥）或删/写任意文件**。
- **未认证伪造**（H1/M1）：`/api/v1/implant/{register,heartbeat,result}` 加认证、结果**校验归属**；心跳只写自己那条，dead 会话 409 不复活。
- **任务被抢**（M2）：轮询 `/task` 改为**每次上线一个会话令牌**，先验令牌再取任务。
- **资源与面收敛**（M4~M8）：请求体上限（登录 8 KiB / 小 JSON 64 KiB / 大块 16 MiB）、gzip 解压 32 MiB；内嵌 MQTT 默认只绑回环且**非回环无凭据拒绝启动**；`?token=` 仅两条 WS 路径；WS 校验 Origin + shell 读上限。
- **密钥卫生**（L2/L4/L5）：初始口令不进日志（0600 文件、**首登自动删**）；清掉文档/脚本里的开发密钥；设置接口不再回显 webhook secret。
- **复审计二轮**（N1~N5）：Windows **目录 junction** 绕过改 fail-closed（`EvalSymlinks` 失败即拒 + 逐段 `Lstat` 拒 `ModeIrregular` + `file:` 单段名）；登录超大 body 从 401 改 **413**；插件**硬链接**写穿改 rename；载荷名拒绝 `CON`/尾点。

**凭据采集（真机反馈，本轮重做）**
- **曾把植入进程打崩**：`CredEnumerateW` 返回**指针数组**，旧代码把槽位地址当结构体解引用 → 有已保存凭据就访问违例、进程退出（服务端只看到任务永远 `sent`）。已改为先取指针再解引用。
- **浏览器密码是垃圾**：旧解析只"扫字节找 `http` 再猜两个串"，没解 SQLite 记录格式。改用 **系统自带 `winsqlite3.dll`** 正经查 `logins`（多 profile、只读副本）：**1109 条假记录 → 78 条真记录**。
- **解密三路**：`v10/v11` 用**各自浏览器**的 `Local State` key 走 AES-256-GCM；`v20`（应用绑定加密）**明确标"无法解密"**并留空、计数；无前缀走老 DPAPI；解出必须过 UTF-8/控制字符校验，**绝不把密文当密码**。
- **结果曾不是合法 JSON**（提示文本拼在 JSON 后）→ 前端必报解析失败；改到 `notes` 字段。
- **500 字节硬截断**（真位置在 `database.go`）→ 可配 `task.output_max_bytes`（默认 **256 KiB**），超限标 `truncated`，更大走外置句柄回读。
- **重活任务并发闸**（默认 2，轻任务不排队）+ 超时等待带上限（不再卡重连）+ `duration_ms/queued_ms`。
- **黑框**：`netsh/reg/schtasks/sc/powershell` 全部走 `execHidden`（`HideWindow` + `CREATE_NO_WINDOW`），`getSysProcAttr()` 同步补 `CREATE_NO_WINDOW`（只 `HideWindow` 仍会分配控制台，闪一帧且是 EDR 高信号）。
- "**RDP 200 过长**"是误读：`CredEnumerateW` ≈ 0.1ms、RDP 段 1–4ms；那 ~200ms 来自 **WiFi**（`netsh` 两次进程启动）。前端已把「本次耗时」与「等待上限 200s」拆开。

**前端**
- **凭据面板**重做：分段标签 + 内滚动表格 + 密码默认打码/复制 + `v20`/`needs_admin`/`truncated` 显式标注 + 统计行；隐藏不轮询、切回不重复下发。
- **标签页回归**：为"切换不卸载"加的那层 div 打掉了面板 `height:100%` 参照 → 内容框变矮。包装层改透传布局，实测撑满内容区。
- **白屏事故**：打包时 `Copy-Item web\dist\*` 在目标目录不存在时把 `assets/` **摊平**到根 → JS 全 404 → 白屏。改为先建目录再拷，并加 `cmd/server/webdist_test.go`（`-tags webui`）守卫"引用 ↔ 实际文件"。

**升级必看**
1. 那 3 个兼容端点需凭据 + `SessionID`（真实植入端不使用，正常上线不受影响）。
2. 仍走 `GET /task` 的自研客户端会 403（需带注册响应里的 `session_token`；**仓库内模板不受影响**）。
3. 管理 API 不再接受 `?token=`（仅两条 WS 路径例外）；构建 `name`/插件名收严。

**如实边界**
- **协议密钥仍是全局同一把且可逆 → "拿到一个样本 ≈ 拿到协议层身份"**。这是下一版第一优先，方案见 [`docs/PROTOCOL-HARDENING.md`](docs/PROTOCOL-HARDENING.md)。
- 内置 TLS、WS 一次性 ticket、MQTT 每会话主题 ACL、AV-Ops L2+ 真机：未做。
- 本机凭据全是 `v20` → `v10` 解出只能靠单测证明；"黑框消失"只能代码断言（无法程序化抓闪烁）。

## [v1.4.1] - 2026-10-24（补丁版）

**一句话定位**：只修"看得见、用不了"的缺陷，另落三项"取参考实现精华"的可用性改进；不加新协议、不动协议帧格式、不改默认值。

**本版摘要**
- **显示**：Linux 会话用户名不再一律 `unknown`（`USER→LOGNAME→SUDO_USER` → `/etc/passwd` → `uid:<n>`）；杀软击杀与启动项回显的乱码修掉 —— 根因是对**整串**输出做 GBK 转换，而回执是"UTF-8 中文 + GBK 工具输出"的混合串，现改**逐行**判定。
- **代理认证**：创建 SOCKS5 代理可选填用户名/口令（RFC 1929），HTTP CONNECT 路径同样校验；留空＝原行为，回执与日志不回显口令。
- **文件预览**：按后缀白名单限制，未识别/禁用后缀弹窗提示（可前缀预览或下载）；服务端二次校验（二进制嗅探 + 图片魔数）；下载通道强制 `attachment + nosniff + CSP sandbox`。
- **Linux/amd64 载荷**：修掉 `light` 档在非 Windows 上编译不过；修掉混淆器改写 `const` 导致全平台构建失败；新增构建期"协议↔监听器通道一致性"拦截（这类载荷必然连上即断）；`transport` 收敛为单一口径。
- **代理持久化**：SOCKS5 代理落库 + 启动按库重建监听 —— 不再"进程重启即丢"；端口被占用时**不崩**（标 `error` + 原因），`DELETE` 后重启不复活。
- **批量下发**：`POST /api/v1/tasks/bulk` + 会话页多选；逐项返回成功/失败（单项失败不影响其它项），一次批量 = 一条审计；上限 200，破坏性任务服务端拒绝。
- **屏幕流可观测**：`/system/stats` 与 `/channels/health` 追加 `screen_stream`（收帧/投递/丢弃/限速丢弃/订阅者/最后帧时间），黑屏时能区分"没人订阅"与"订阅者太慢"；丢弃打断频 warning；不给图像帧加压缩。
- **设置页**：4 个分页里的 10 个配置分组默认折叠，点标题再展开。
- **Rust 植入端**：结论**可行**并实测体积 —— `light` 等价物 **350,720 B**（Go 同形态 2,946,805 B，小 8.4 倍），`light+http` 走 Windows SChannel 的 TLS 增量仅 **17,408 B**；立项 v1.6，本版不写产品代码。
- **文档**：新增 `docs/VSHELL-ANALYSIS.md`（含许可证红线：只吸收设计、不搬代码）、`docs/RUST-IMPLANT.md`、`docs/rust-probe/`；`ROADMAP.md` 重写。

**关键实测**
- 代理认证：`[05 01 00]`→`05 ff`；错口令 `01 01`；HTTP 无凭据 407 / 有凭据 200。
- 乱码前后：`[+] 鎸佷箙鍖栨垚鍔?` → `[+] 持久化成功`；`== EDR Kill (鍑绘潃) ==` → `(击杀)`。
- 预览：`.exe/.zip` 415；`.xyz/.svg` 409（force 后 200）；2 MB 文本 `truncated=true`；伪装图片 415。
- 隧道：重启后 `restored=true` 且端口重新监听；占端口时日志 `restored 0/1 (1 failed: port 11190 in use)` 且服务端存活。
- 批量：真 id + 不存在 id → 200 部分失败，成功项照常拿到结果；`edr_blind` 全被拒。
- 屏幕流：3 帧 → `frames_in=3, frames_delivered=3`；快速 5 帧 → `limits_hit=4`，warning 仅 1 条。

**如实边界**
- **Linux 运行时未验证**（本机无 WSL/Docker）：只到"构建期 + 纯函数单测 + 静态 ELF 检查"，"启动即 panic / 被 EDR 杀"证伪不了。
- **历史乱码不可回溯**：旧载荷产物是"合法但错误的 UTF-8"，只有重新部署新载荷后的新结果正确。
- **代理认证在 C2 侧监听器**（植入端只是 TCP 中继，不解析 SOCKS5）；请求了认证但服务端未开启时前端 fail-closed，不静默降级。
- **批量下发是补丁版里唯一新增的对外 API**，已在 ROADMAP 记账；其 400（非法请求）不写审计。
- **屏幕流**：`frames_dropped` 只覆盖订阅者 send 缓冲满（`WriteMessage` 写失败未计入）；未用真实植入端采集载荷验证。
- **预览**：25 s 同步超时、>64 MB 直接 413；超大文本只回前 64 KB，但植入端仍回传整文件（无 range 读取）。
- **Rust**：`full` 档 650 KB~1 MB 是**推导值**；`docs/rust-probe/` 是可复现探针，不是产品代码。

**其它**：新增 `GET /api/v1/tasks/{id}?raw=1` 无损回读原始输出；任务失败也保留输出；`go test ./...` 23 包全 ok、两份植入端镜像 62 个 `.go` SHA-256 一致、`e2e_smoke` 19 项 0 失败、`mcp_smoke` 18/18。

## [v1.4.0] - 2026-09-28（已发布）

**一句话定位**：把 C2 从"能用"推到"能长期稳定用" —— S1~S6 六个阶段 + 两次 AI/agent 修复，每阶段本地验证并与实测数据一并落档；未验证项如实标注（条目见 [ROADMAP.md](ROADMAP.md)）。

**本版摘要**（一行一项；关键数字与对外契约见下表）
- **S1** 开放 MCP 接口 + 公共执行基础设施：工具元数据单源化、统一结果信封与大结果外置回读、审批改"默认危险"，并修掉两处既有安全缺陷（fail-open 审批绕过、路径穿越）。
- **S2** 内置 Agent 长任务可靠性：异步任务状态机 + 状态落盘、长结果外置与回读、上下文四层与 token 双预算、SSE 断点续传、循环护栏与分级审批、离线评估门禁。
- **S3** 免杀分层治理：字符串混淆盲区与 DLL 路径降特征、签名顺序契约、Go 构建指纹、PE 资源/图标/版本信息/时间戳、`.symtab` 与节名规范化。
- **S4** `exec_module` 内存模块（按需加载 + ABI + 一次性 token + 9 步校验链）+ 会话能力位图 + 体积实测矩阵。
- **S5** WebSocket 主动探测面收敛：只对一条路径升级 + Host 收敛与域前置 + 中继显式失败（不再静默）。
- **S6** 杀软对抗分级 AV-Ops（表驱动分级 + 聚合入口 + 审计 + 破坏性任务禁自动重投递 + 控制台面板）+ 内存执行加固 + 配置热重载报错可见。
- **AI/agent 修复**：流式调用改空闲超时 + LLM 失败原因可见；`assistant.tool_calls` 与 `tool` 回执不成对导致的 400 已修。

| 阶段 | 做了什么 | 关键数字 / 对外契约 |
|---|---|---|
| **S1** | 工具元数据单源化（REST `/api/v1/mcp/tools`、内置 AI function schema、MCP `tools/list` 三处同源）；统一信封 `{status,data,error,meta}` + 超限落盘 `data/mcp-results/` 并用 `result_read` 分页回读；`isRiskyTool()` 由 fail-open 改为"默认危险、只读白名单免审批"；新增 `resolveToolPath()` 堵路径穿越；对外 MCP 服务端 `mcp.*`（默认关闭、只绑回环、空 token 拒绝启动） | 注册表 **38 个工具**（37 + 回读元工具 `result_read`；read 13 / confirm 14 / danger 11）；`task_id`/`pid`/`local_port`/`timeout_sec` 由 string 改 **integer**；`scripts/mcp_smoke.ps1` **18/18** |
| **S2** | 事件驱动等待（`Subscribe`/`WaitSettled`，不再 sleep 轮询）；4 张 `agent_runs`/`agent_steps`/`agent_tool_calls`/`tool_results` 表 + `agentstore`（幂等 DDL）；唯一结果转换点 `mcp.InlineForModel`/`ModelView`；上下文四层（**常驻层逐字节稳定**）；三处硬上限 + `loop_detected`；`ai.consent_policy`；`trace_id` 贯穿；SSE `id: <seq>` + `Last-Event-ID` 续传与 `resync`；桩 LLM 离线评估门禁 | `inline_limit` 默认 **8192 字节**；`ai.max_turns=20` / `max_tool_calls=40` / `max_wallclock_sec=900`；事件缓冲 **512 条 / 2 MiB**；黄金集 **12 例**；`go test ./...` 全绿（13 包）；`scripts/e2e_smoke.ps1` **19 项 0 失败** |
| **S3** | 字符串混淆补齐（转义字面量 + 全部反引号原始字符串）与 DLL 路径降特征；`finalize_order.go` 把"字节加工顺序"写成契约（**签名必须是最后一步**）；`ScrubGoVersionStrings` 全文件扫描（只清零、长度不变）；`patch_resources.go`（步骤 **`pe_resource_patch`**，默认不注入）+ 预设 **`resource_preset="neutral"`**；`NormalizePESections`（步骤 **`section_normalize`**，默认执行）+ `coverFreedSectionRVA()` 修"资源预设导致载荷无法运行"的回归 | DLL 明文高信号 API 名 11→0、`http://` 2→0、ETW 4→0；`go1.20.14` 残留 1→0（魔数 / `Go build ID:` / `go1.x` 三项全为 0，且产物字节数不变）；资源开启 exe/dll 各 **+2048 字节**（默认不注入时前后两次构建字节数完全一致）；节规范化 **-512 字节**、节数 **6→5**、`PointerToSymbolTable` 3468800→0；`LoadLibraryEx` **5/5 LOADER OK** |
| **S4** | `exec_module` 内存模块：ABI 契约 `internal/common/moduleabi`（三份副本由单测钉住，导出 `tsh_module_abi()` / `tsh_module_main()`，返回码 `0/-1/-2/-3/-4/-5/-6`）+ 三层版本握手 + `POST\|GET /api/v1/sessions/{id}/module` + 新帧 `TypeModuleData(0x0E)`（裸字节、不入 tasks 表）+ 一次性 token（TTL 120s）+ 9 步校验链；会话能力位图 `internal/common/features`（`cap:v1:<hex>` 烘进载荷、随心跳上报，服务端 `Resolve()` 上报优先、老载荷按 OS 兜底） | 发布版本机实测（windows/386）：`light`+tcp **2,946,805 字节**、`execmodule` 门控 **+27,136 字节**、`full`+tcp 相对 `light` **+575,488 字节**（体积大头是传输栈，不做模块化）；示例模块 `cred_probe` 7,680 字节、`credentials` 搬模块可省 67,584 字节；light **11 项** / full **31 项**能力；真机 E2E **21/21**、两份镜像 63 文件 SHA-256 一致 |
| **S5** | WS 只对 `listener.ws_path`（默认 `/`）一条路径升级，变形路径与不完整握手一律回**普通 404**（不再回 `Sec-Websocket-Version`，并去掉 `http.ServeMux`）；新增 `listener.ws_host_allowlist`（空 = 不检查）；植入端 WS 吃 `front_domain`，与 HTTP 同口径；中继明确维持"不支持"但不再静默失败 | 非 TCP 通道 `POST /sessions/{id}/relay` 回 **409** + 中文原因；`ListRelayNodes` 返回非 nil 空切片；被拒升级记结构化日志（不记请求头与 query）；`ws_path` 为**全局配置**，改动必须同步改植入端 `server_url`；`go test ./...` 全绿 + 真机 E2E（WS 载荷上线 + `whoami`、`curl --path-as-is` 探测与未知路径不可区分） |
| **S6** | `internal/common/avops` 表驱动分级（L0 侦察默认开只读 / L1 用户态温和默认开需确认 / L2 强 / L3 BYOVD（`byovd_load`\|`byovd_unload`\|`byovd_kill`、`ppl_kill`）/ L4 检测面抑制，fail-closed 三条）；聚合入口 `GET /api/v1/av-ops`、`GET\|POST /api/v1/sessions/{id}/av-ops`（七步前置检查 + `impact{}`/`checks[]`/`warnings[]`）；服务端看门狗超时；`avops.TaskNoRetry` 堵两条自动重投递路径；控制台「对抗分级」面板；内存执行加固（IAT 层退出桩 + stdout/stderr 回传）+ `config.Reload()` 报错经 `/health` 与 `/settings` 可见 | 注册表仍 **38 工具**（L1+ 不经工具面触达，两条守卫钉住）；`avops.allow_l2/l3/l4` 默认 false、`require_confirm` 默认 true；`timeout_sec` 默认 120 / 上限 600；`go test ./...` **19 个测试包全绿**；实测载荷退出码 **7**、30s 内 **15 次采样全程 `active`**、stdout `HELLO_MEMEXEC`；两份镜像 64 文件 SHA-256 一致 |
| **AI/agent** | ① 流式调用被 `http.Client{Timeout}` 的总时长掐断 + 出错兜底只发 SSE error → 新增不带总时长的 `streamClient`，`ai.timeout` 语义改为**空闲超时**，兜底正文必带失败原因；② 上游不给 tool_call id（写回 `"id":""`）与若干早退分支不补 `tool` 回执 → 缺失 id 补 `call_auto_<index>`，新增 `context.sanitizeToolPairs()` 在**装配出口**补齐"未完成回执"（不伪造结果） | `tool_pair_test.go`（6 个子用例 + 装配出口断言）；`go test ./...` **19 包全 ok** |

**如实边界（未验证 / 未做，别当成已完成）**
- **签名与域前置**：真实证书 / EV 与目标机信任链落地**仍需操作员准备**（本机只有自签实测 + 签名顺序契约单测）；真实 CDN 域前置联调、`wss` 真实证书链、uTLS/JA3 指纹、WS 拟态反代、HTTP/2 **均未验证**（WS 仍是 Go 标准库 TLS；本步不改 TLS 指纹、不加新 tag、不动 `go.mod`）；`ws_path` 未做 per-listener 覆盖。
- **AV-Ops**：**L2 / L3 / L4 的真实执行未验证**（默认关闭，L3 还需操作员自备 `purpose=rw|both` 驱动，**驱动实际加载未真机验证**）；**L4 没有任何落地动作**（`implemented:false`、`action_count:0`，不造"点了没反应"的假入口）；面板侧"破坏性动作成功下发"分支未实测；协议层"同一 task ID 再送一次必再执行"仍成立（植入端每次新连接 `clearResultCache()`，只是服务端不再自动重投递）。
- **`exec_module`**：只真机测过 **TCP** 通道（HTTP/WS/MQTT 下行已接线、编译通过、未真机跑）；模块单帧下发上限 **4 MiB（未做分块）**；模块自身字符串是明文；token 只在内存（服务端重启使在途 token 失效）；**未暴露给 MCP / Agent 工具面**。
- **内存执行加固**：只覆盖 **IAT 间接调用** —— 载荷运行时 `GetProcAddress` 解析地址后裸调、或把退出调用静态链入自身代码的**拦不到**；`TerminateProcess`/`NtTerminateProcess` 只认 `GetCurrentProcess()` 伪句柄（传自身真实句柄放行）；`WriteFileEx`/`NtWriteFile`/自开 `CONOUT$` 的输出不捕获，**宿主自身没有有效 std 句柄时（无控制台启动）stdout 捕获为空**（结果里写明原因而非空串）；**inline hook 未做**（原写的"IAT + inline hook 双保险"只完成 IAT 一半）；`dll` 路径在宿主线程上同步执行被映射代码，该分支**未真机验证**。
- **静态降特征的边界**：资源修补只吃**服务端本地** `.ico` 路径（**不接受客户端上传字节**）、头部空间不足直接报中文错误而不重排、`CheckSum` 置 0、**不做 `RT_MANIFEST`**、时间戳不得晚于构建机当前时间，且只对 Windows `exe`/`bin`/`dll` 生效（**C 植入端（mingw）未接入**）；签名之后仍有改字节步骤即打 error（防白签）。
- **其它未做**：`nano`（≤1.8 MB）**做不到**（核心标准库地板 **2.01 MB**，最小 TCP 栈地板约 2.8 MB）；`tasks.output` 仍被截到 **500 字节**（限制重启恢复的结果长度）；挂起会重置 `max_wallclock`/`max_turns` 预算；`ai.long_task_threshold_sec` 只走 YAML（未进设置页 PUT 白名单）；本机 `CGO_ENABLED=0`，`go test -race` 在 windows/386 不可用；前端把 run 跨轮 timeline 当"本轮步骤"重画的缺陷**未修**；同一条 assistant 消息里的**第二个并行 `tool_calls` 仍未修**。

**其它**
- 恢复过的 run 事件缓冲由写死的 **256** 收敛成唯一常量 `agentEventBuffer=8192`（此前恢复后的 run 缓冲只有新 run 的 1/32，最先被丢的恰是 `final`/`done`）。
- 会话不存在返回 **404 `session_not_found`**（此前一律 500），**17 处**下发类 handler 全部改走 helper，并用**源码扫描**用例把这类错误码钉住。

## [v1.3.5] - 2026-09-15

重点：**直击"开了国产杀软就起不来"** —— 构建后 **Authenticode 代码签名**（实测已签上、可复核）、**8 条加载器链**（白加黑/计划任务/LOLBin/内存加载，不落地未签名 PE）、**真 DLL 载荷**（c-shared + mingw，加载即启动、导出名可配，白加黑/rundll32 真正可用）、**BOF 改为按需编译**（默认载荷 `beacon*` 归零）、**Go 构建期指纹擦除**（buildinfo 魔数 / build ID）；同时做了**一次 Web 控制台 UI 全面优化**。

### 🎨 Web 控制台 UI 全面优化
- **先修一个根因**：很多组件写的是 `var(--text-dim, #9a9aab)` 这类"变量根本没定义、只有深色兜底值"的写法 —— **浅色主题下这些地方颜色全是错的**。现在把两套命名（`--color-*` 与 `--bg/--text/--border/--warn…` 短别名）统一指向同一组 token，并补齐**间距/字号/动效标尺**（`--sp-1..8`、`--fs-xs..2xl`、`--ring`、`--transition`）与**键盘焦点环**（`:focus-visible`，此前只有 `:hover`）。
- **新增一层基础件** `web/src/components/ui/index.tsx` + `index.css` 里的 `ui-*` 工具类：`Card`（卡片）、`Section`（可折叠分组）、`Badge`/`RiskBadge`（状态与风险等级）、`Callout`（提示条）、`Field`/`Check`（表单字段）、`Empty`/`Skeleton`（空态与加载骨架）、`Stat`/`KeyValue`/`Toolbar`/`Code`。
- **生成载荷页（改动最大）**：
  - 「高级选项」与「免杀与落地选项」改成可折叠分组（后者带一句"默认按最小特征设置"的说明），一屏不再堆 30 多个控件；
  - 结果面板新增：**落地建议**（`loader_advice_title/tips`，直接给出"直接运行 → 计划任务 → 白加黑 → 内存加载"的降级顺序）、**签名结论 Callout**（已签名/未签名 + 未签名时明确告诉你"装 360 的机器会拒绝执行"）；
  - 一键上线命令从"一长条 10~14 条"改为**分组 + 搜索 + 复制全部**：`全部 / 下载即执行 / 加载器链` 分段切换、按命令/手法/前置条件搜索、每条标注 **加载器链 / 直连** 与**风险等级**徽标；
  - `format=dll` 时出现「DLL 载荷」选项组：导出函数名（rundll32 用/白加黑可填宿主期望的系统 API 名）与「DLL 加载即启动」开关，并显示本机是否装了**架构匹配的 mingw gcc**（缺哪个一目了然）。
- **布局与导航**：侧栏折叠状态持久化（`localStorage`）、折叠态图标居中并带 `title` 提示、窄屏（<900px）浮层侧栏加遮罩与顶部汉堡入口、点击导航自动收起；顶栏与内容区内边距在窄屏收敛。
- **会话详情面板**：头部改成两行（主机名 + 状态徽标 / 系统·架构·地址·进程·用户）；13 个 tab 改为**常用常驻 + 其余收进「更多 ▾」下拉**（信息/文件/进程/Shell/无文件常驻，其余收纳），关闭按钮改为 hover 变红防误点。
  - **踩坑记录 1**：下拉一开始点不出来 —— tab 条上的 `overflow-x: auto` 把绝对定位的菜单裁掉了（菜单在 tab 条内部渲染）。改成 `position: fixed` + 用 `getBoundingClientRect()` 算坐标，并让 tab 条 `overflow: visible` 后正常。
  - **踩坑记录 2**：会话详情的 tab 文案与「更多」按钮在窄屏会被挤成两行、把内容顶下去 —— tab 条改为 `flex-wrap` + 吸顶。
- **载荷 ID 可见可复制**：结果面板把**载荷 ID** 单独列出并支持一键复制（此前只藏在"下载 URL"里）；「一键上线命令」里带占位符的加载器链命令新增 **「填入载荷 ID」**，一次把 `<DLL载荷ID>` / `<shellcode载荷ID>` 全部替换成真实 ID，`<宿主进程>` 之类仍需人工替换的占位符保留高亮。
- **回连节奏参数不再"两处打架"**：以前「生成载荷」页把心跳/重试/启动延迟**预填成写死的 60s / 10% / 3 次 / 5s**，于是「设置 → 植入端默认参数」里配的值被前端预填值直接覆盖 —— 用户在设置里配了默认值，构建页还得再填一遍，而且**两边不一致时以谁为准完全看不出来**。现在这些输入框**默认留空**，留空（请求里为 0）＝ 服务端按顺序取 `implant.interval`/`jitter`/`retry_wait`/`startup_delay_min/max`，未配置时回退 60s / 20% / 5s / 2~10s；输入框**placeholder 直接显示服务端当前生效值**（`GET /api/v1/builders` 新增 `implant_defaults` 字段），下方还有一行"留空 = 用服务端当前配置（60 秒）"的说明。只有**确实要覆盖**时才填。顺带统一了一处口径不一致：`implant.jitter` 的配置默认值原本是 **10%**，而能力接口对外声明与构建回退都是 **20%**，现统一为 20%。
- **动效与状态灯（用户实测反馈的 bug）**：终端光标"狂闪"、右上角在线指示"爆闪" —— 根因是本项目自己的 `prefers-reduced-motion` 规则写成了 `* { animation-duration: 0.01ms !important }`，把**所有 `infinite` 动画压到 0.01ms 却仍在无限循环**（≈10 万次/秒）。xterm v6 的光标闪烁就是 CSS `animation: blink_xxx 1s step-end infinite`，所以首当其冲。现在改为：只收敛 `transition-duration`，要停的装饰性无限动画**逐个点名 `animation: none`**，**永不压缩动画时长**（`web/src/index.css` 该段已写明原因，勿改回）。同时顶栏「在线」不再写死，改为**每 20s + 窗口聚焦时探测 `/api/v1/health`**，拿到非 5xx 响应即视为在线，并显示最后检查时间。
- **设置页拆成分页**（用户反馈"都挤在一块，视觉上很难受"）：原先一页从上到下堆 10 个分组（滚动找、还要靠滚动监听高亮侧栏）。现在按主题拆成 **4 个分页**，左侧导航直接切换、**同一时刻只渲染当前分页**：① 通用与服务（通用与服务 · 监听器与回连 · 安全与防测绘 · 日志与审计）② 植入端与载荷（植入端默认参数 · 载荷构建与签名）③ 集成与通知（通知 Webhook · AI 副驾驶）④ 账户与鉴权。
  - `draft`/`baseline` 仍是组件级单一状态，**切页不丢未保存改动**，吸顶保存条依旧一次提交整份配置并按分组汇总"待保存：监听器与回连、AI 副驾驶…"；侧栏每个分页带**未保存圆点**与段数徽标。
  - 支持深链接：`/settings?page=implant`；旧的 `/settings#sec-ai` 这类锚点会映射到对应分页；没带参数时记住上次停留的分页。
  - 版式：内容列限宽 1040px（页面 1440px 居中）、分页标题下有分隔与段摘要、分组间距走 `--sp-*` 标尺、窄屏侧栏变横向可滚动的标签条 —— 不再"贴着保存条堆叠"。
- **设置页里「通用与服务」「日志与审计」从只读变成可写**：这两个分组的保存接口其实从 v1.3.5 起就放行了（`server.api_host`/`api_port`/`logging.level`/`logging.format`/`listener.heartbeat_timeout`/`listener.write_queue_size`），但页面上还挂着"该分组当前无法保存，请改 server.yaml"的旧提示、输入框全是 disabled —— 属于**前后端口径不一致**。现在输入框可直接改并随保存提交，并明确标注生效方式：**改主机/端口/写队列需重启服务端**，日志级别/格式/心跳超时**保存即热生效**。
- **关于页的许可证与文档改成在线地址**：原先写的是 `/LICENSE`、`/USAGE.md` 这类同源相对路径，而这些文件只存在于部署目录、并不由控制台的静态资源提供 —— **点了就是 404**。现在全部指向 GitHub 仓库的在线预览（`.../blob/main/...`），并补齐 `docs/EVASION.md`、`docs/LOADERS.md`、`docs/DEPLOY-DOMAIN-CDN.md`、`SECURITY.md`；顶部原本两个 `href=""`（GitHub / 官方文档）也一并填上。
- **各页面统一**：仪表盘与会话列表改用统一的卡片/统计块/徽标/空态/骨架屏（含"没有会话"与"筛选无结果"两种空态区分）、表头吸顶、窄屏自适应；设置页按语义分组并配吸顶保存条（显示"有未保存修改"），**新增代码签名等 `builder.sign_*` 配置项可直接在页面上填写**；登录页与关于页统一卡片化排版（版本 1.3.5 + 合规声明）。

### 🛌 动态免杀第一批：休眠期内存加密（sleep mask）+ 去 RWX

**先把概念分清楚**（上一版把它们混在"免杀"里说，是不严谨的）：

| 类别 | 作用对象 | 对"运行即被拦"（360/电脑管家）有用吗 |
|---|---|---|
| **静态降特征** | 文件里的字符串/符号/构建指纹 | ❌ 基本无用 —— 那层看签名、信誉、投放路径与运行时行为 |
| **动态免杀** | 进程运行时的内存与调用行为 | ✅ 这才是对付内存扫描/行为引擎的 |
| **落地（delivery）** | 怎么把载荷送上目标机 | ✅ 对付"未签名 PE 被拒绝执行" |

本次只动**动态免杀**这一列：

- **新增 `sleepmask_windows.go`（+ 非 Windows stub）**：在"长时间不做事"的窗口
  （启动随机延迟、HTTP 轮询间隔、重连退避、非工作时段）里，对**我们自己的堆缓冲**
  做 XOR 加密，休眠结束再还原；休眠改走 `ntdll!NtDelayExecution`（经 apihash 解析、
  不进 IAT 明文），并且**分片 ≤300ms + 随机抖动** —— 不再是一个固定节奏的 `Sleep(大值)`。
  - 参与加密的：**隧道 SM4 子密钥**、**任务结果缓存**（结果里可能有凭据/文件内容）。
  - **不参与（如实说明）**：① 整个镜像/代码段 —— Go 的 GC/调度器/信号栈时刻在跑，
    加密代码段或 runtime 元数据必崩（这是 Go 植入端做 Ekko/Foliage 式全量 sleep mask 的
    根本障碍）；② 主 AES 密钥 —— `initAES` 之后原始密钥已零化并置 nil，剩下的是
    `cipher.AEAD` 内部密钥表（Go 侧不可达）；③ **C2 地址/sessionID 这类 string** ——
    Go 字符串可能位于只读段，原地写入即 ACCESS_VIOLATION，要覆盖需先把它们改成 []byte
    存取（已列入 ROADMAP）。
  - **并发正确性**（这块最容易写崩，所以设计得很保守）：用密钥的路径（`initAES`/`encrypt`/
    `decrypt`/`sm4*Tunnel`）先调 `ensureUnmasked()`——置 abort 标志并在 ≤1 个分片（≈300ms）内
    等到还原，任务结果不会被卡住；结果缓存与"发送用的同一块缓冲"不能互相干扰，休眠期间
    缓存时存的是 `maskIfMaskedCopy()` 返回的**加密副本**，原缓冲保持明文供发送；
    `masked` 状态与批量加解密由 `maskStateMu` 串起来，但**不覆盖整个休眠窗口**，
    所以 `cacheResult` 不会被卡几分钟。
- **实测到什么程度（别夸大）**：渲染模板后 windows/386、windows/amd64、light、evasionscan
  四种组合**编译全部通过**；算法对称性与并发设计经人工审查；**运行期行为未经实测**
  （本机 360 会删掉任何新生成的 PE，无法执行）—— 需要你在放行环境里按下面的方法验证。
- **你可以怎么验证**（给操作员的具体步骤）：
  1. 在放行环境上线（HTTP 通道效果最明显，轮询间隔 ≥2s 才会触发加密）；
  2. 用 Process Hacker / x64dbg 在休眠窗口里搜索结果缓存内容（例如刚执行过的
    `whoami` 输出、凭据采集结果）与 `TOSHELL_CFG`/SM4 子密钥特征 —— 加密窗口内应当
    **搜不到明文**；唤醒（心跳/任务）后再搜可以看到；
  3. 观察任务是否仍正常：休眠期间下发的任务最迟 1 个分片（≈300ms，最多 2s）后恢复处理，
    结果不应出现损坏（若出现解码失败/协议错误，说明加密门有问题，请反馈）。

### 🧹 去 RWX（写 → 执行两段式保护）
- 内存扫描器把"PAGE_EXECUTE_READWRITE 私有无映像内存 + 写入后立即执行"视为核弹级特征。
  本次审计植入端所有 `VirtualAlloc/VirtualProtect/NtProtectVirtualMemory` 调用点，
  改为 **RW 写入 → RX 执行** 两段式（需要再改内容时先改回 RW），不再同时请求 RWX。
  少数确实无法避免的场景在代码注释与 CHANGELOG 中单列说明（见下）。
- 具体改动文件与例外见本节末尾的审计结果（由 `memprotect_windows.go` 统一提供
  `allocRW`/`protectRX`/`protectRW` 辅助函数）。

### 🔏 构建后代码签名（Authenticode）——本版最重要的一项
- **背景（实测）**：装有 360 安全卫士/腾讯电脑管家等国产安全软件的主机上，**未签名的新 PE 会在"创建进程"阶段被拒绝执行并删除文件**（连 Hello-World Go 程序也一样；微软签名的 `notepad.exe` 副本可正常运行）。改载荷代码对这一层无效，**签名是"能不能跑起来"的敲门砖**。
- **服务端实现**（`internal/server/builder/sign.go`）：构建产物落盘前签名，`size`/`sha256` 按签名后的字节计算，保证下载物与接口一致。
  - 证书两种模式：`sign_pfx_path` + `sign_pfx_password`（证书文件）或 `sign_thumbprint`（本机证书存储 `CurrentUser\My` 按指纹取证书）；
  - 签名栈：优先 `signtool.exe`（配置路径 → PATH → Windows SDK 目录；**只有指纹模式**用它，避免证书密码进命令行），否则回退系统自带的 PowerShell `Set-AuthenticodeSignature`（**pfx 密码通过环境变量传给子进程，不出现在命令行**）；
  - `sign_fail_closed=true` 时签名失败即放弃该载荷；默认只告警并返回未签名产物；
  - 签名后立刻用 `Get-AuthenticodeSignature` 复核，把 **签名者/状态/中文说明**随构建响应回传（`signed/signer/sign_method/sign_status/sign_message`），前端「上次构建」直接显示。
- **实测（本机端到端，未执行载荷）**：`New-SelfSignedCertificate` 生成自签证书 → 导出 pfx → 服务端构建 → 产物 `Get-AuthenticodeSignature`：`SignatureType=Authenticode`、`Signer=CN=ToShell Test Signing`（指纹一致）、体积 +1,427 字节；因自签根未导入，`Status=UnknownError`（"chain terminated in a root certificate which is not trusted"）——这正是自签名的预期状态，**导入目标机「受信任的根证书颁发机构」后即为 Valid**。
- **踩坑记录**：Windows PowerShell 5.1 的 `Get-PfxCertificate` **没有 `-Password` 参数**（实测报"找不到与参数名称 Password 匹配的参数"），改为 `X509Certificate2(path, password, flags)` 构造函数（5.1/7 通用）；复核状态为 `UnknownError` 但取到签名者时，语义应是"**已签名、链不受信任**"而不是"未签名"，已按此修正结论文案。
- 配置项与自签证书生成/导出/导入步骤写进 `configs/server.yaml.example`（两份）与 `USAGE.md`。

### 🧩 加载器链：不把未签名 PE 落到目标机（8 条）
- `oneLinerSet` 除原有「下载即执行」变体外，新增 **8 条加载器链**，每条都带 `note`（前置条件、占位符含义、**国产杀软下的风险等级**），前端直接渲染：
  1. **白加黑 · 签名宿主 DLL 侧加载**（把 dll 改名成宿主会加载的 DLL 放同目录 → 启动签名宿主；磁盘上没有未签名 PE，风险中）；
  2. **计划任务 · 已签名宿主加载**（`schtasks /create` + `/run` + `/delete`，动作 `rundll32` 加载我们的 DLL）；
  3. **LOLBin · rundll32 侧加载**；4. **LOLBin · mshta 脚本下载并加载**（内联 JScript + WinHttp + ADODB.Stream）；
  5. **LOLBin · regsvr32 Squiblydoo**（如实说明本项目不托管 `.sct`，需操作员自备）；
  6. **LOLBin · certutil 下载 + 宿主加载**；7. **内存加载 · PowerShell 注入 shellcode**（不落地 PE，hex/`shellcode_bin` 分别解码）；8. **内存加载 · mshta + 签名宿主注入**（骨架）。
- Windows `dll`/`shellcode`/`shellcode_bin` 以前只回"不支持一条命令上线"，现在返回纯文本加载器链（兼容字段 `one_liner` = 白加黑命令）；exe/raw 由 6 条变 14 条。
- 新增纯函数 **`LoaderAdvice(targetOS, format, signed)`**：构建响应新增 `loader_advice_title` / `loader_advice_tips`，按"是否已签名 + 平台/格式"给出**该走哪条链、按什么顺序降级**（直接运行 → 计划任务 → 白加黑 → 内存加载），并写明"签名很脆弱：签名后再 UPX/改资源会让签名失效"。
- 新增文档 **`docs/LOADERS.md`**：什么时候用哪条、前置条件、国产杀软下的风险、常见失败原因、合规声明。**本项目不内置任何第三方加载器/宿主程序**，宿主 exe 与其 DLL 名、SCT 脚本均由操作员自备并自负合规责任。

### 🥷 BOF 改为按需编译（默认载荷 `beacon*` 归零）
- 上一版体检里唯一剩下的高信号明文就是 BOF 兼容层的 **Cobalt Strike Beacon API 名字**（`BeaconDataParse`/`BeaconOutput`/`BeaconPrintf`… 实测 22 处，靠 pclntab 保留）。这是 BOF 二进制的符号契约、**不能改名**，所以改为**按需编译**：`bof_windows.go` 标签改成 `windows && !light && bof`，默认走新增的 `bof_stub_windows.go`（返回"BOF 未编译进本载荷"）。
- 生成载荷页新增「BOF 支持」开关（默认关，提示代价）；服务端请求字段 `bof_enabled`。
- **实测**：默认载荷 `beaconAPI=0`；勾选后 `beaconAPI=22`（证明门控生效），且体积从 3,551,880 → 3,656,840（+105KB，就是整套 BOF 兼容层）。

### 🫥 Go 构建期指纹擦除（`internal/server/builder/harden.go`）
- `-s -w` 去不掉 Go 的 **buildinfo 块**（`\xff Go buildinf:` 魔数 + 内嵌 Go 版本串）与构建 ID（`Go build ID:`），而它们是 Go 家族 YARA 规则最稳定的命中点。新增 `ScrubGoFingerprint(bin)`：**只做原地 0x00 覆盖、绝不改变长度**（PE 节表/RVA/重定位/UPX 输入全部不受影响），擦除 ① 全部 `\xff Go buildinf:` 16 字节头；② 该头后 512 字节窗口内的 `go1.x.y` 版本串；③ `Go build ID:` 前缀（规范形态连 ID 与换行一起清）。**pclntab / 符号表绝不触碰**（运行期栈回溯与 GC 的核心数据，且属 garble 的职责）。
- 接入点：Go exe 与 DLL 两条编译路径（都在 UPX 之前），**实测**默认载荷 `Go buildinf=0`、`Go build ID:=0`。
- 单测 `harden_test.go` 覆盖擦除/幂等/边界（窗口外版本串不动/非 Go 文件字节不变）。已知边界：函数**不能**用于服务端自身产物（服务端含 `pecheck.go` 的同类常量）。

### 🩹 修复：SOCKS5 代理并发隧道上限 100 → 300
- **现象（实测）**：同时开多个测速/多标签页时，代理会"看起来崩了"——新连接一律失败、下载 0。排查结果：植入端 `maxTunnelConns = 100` 被**打满**，`tunnelSem` 信号量为空后新隧道直接被拒（`sendAckMsg(ok=false,"too many connections")` → 服务端 `notifyClose` + `CloseTunnel` → 浏览器看到连接立即失败）。实测：隧道数钉在 100/100 时并发 12 条 100 KB 请求**全部失败**（`http_code=000`），回落到 79 条后单连接立刻恢复 200。
- **为什么容易打满**：浏览器对单域名保活 6+ 条连接，一个测速站还会开 4~16 条并行流，两三个测速叠加就能占满 100；而隧道空闲回收要 `readLoop` 5s×120 ≈ **10 分钟**，期间一直占坑。**叠加今天修掉的那个 readLoop panic 缺陷时更致命** —— 每条卡死的下载会**永久占住一个坑**（readLoop 死了 → `writeLoop` 永远等 `<-e.readDone` → `finishClose/del` 不执行 → 信号量不释放），于是"越测越容易崩"；而植入端每次重连 `resetPool()` 清空残留，所以它又"自己恢复"。
- **改动**：`release/implant/tunnel.go`（两个镜像目录同步）`maxTunnelConns 100 → 300`，仍远小于 `maxTunnelGoroutines(500)`。**需要重新生成载荷才生效。**
- **实测（新载荷）**：并发隧道可稳定超过 100（旧的 100 上限下必然被拒），单连接下载正常。

### 🩹 修复：SOCKS5 代理「下载传几百 KB 后永久卡死」（上行正常）
- **现象（实测）**：经代理下载 1 MB/5 MB 分别只到 302 KB/335 KB 就**彻底停住**，10 MB 在 120 s 内只到 172 KB；同一时刻 `tunnel.bytes_out` **零增长**、植入端 CPU 几乎不动、会话仍显示 active，而**上传完全正常**（5 MB / 485 KB/s）。表现为测速"延迟正常、下载 0 Mbps、上传正常"。
- **根因**：`release/implant/tunnel.go` 的 `readLoop` 把"读入数据区"的上界写成了 `cap(fb)`。池缓冲容量公式是 `frameHdrLen+nonceLen+envHdrLen+maxRead+tagLen`，**cap 里那 16B 是留给 SM4-GCM tag 的**；按 cap 读会让单次 `Read` 最多返回 `maxRead+16` 字节，于是 ① `sm4GCMSeal` 的 `append(tag)` 越过 cap → 重新分配新数组而返回值被 `_ =` 丢弃（fb 里留下没有 tag 的密文）、② `fb[:frameHdrLen+nonceLen+envHdrLen+n+tagLen]` 越界 **panic**，被 `readLoop` 里**空的 `recover()` 静默吞掉** → 该隧道**唯一的下行产出 goroutine 直接消失**（`writeLoop` 还在等 `<-e.readDone`，隧道既不产出数据也永不收尾）。
- **年龄**：该行自 **v1.2.0 首次开源导入（2026-08-27）** 就存在，属长期潜伏缺陷（触发条件是单次 Read 拿到 >64 KB，取决于目标侧内核缓冲被填满，与目标是谁无关），**不是本次改动引入**。
- **修复**：
  1. 读上界收紧为 `frameHdrLen+nonceLen+envHdrLen+maxRead`，tag 余量不再被数据吃掉；
  2. `readLoop` 的 panic 兜底改为按"读侧结束"收尾（幂等 `closeReadDone` + 关目标连接），杜绝"看着 active、实际再不出数据"的僵尸隧道；任何未来的 panic 都会让隧道干净结束而不是无限挂住；
  3. 补上**方向不对称**：下行热路径（`readLoop` 的 `sm4GCMSeal`、`sendCloseAsync`）此前直接使用 `tunnelKey`，而上行解密走 `sm4DecryptTunnel` 里已有 `ensureUnmasked()` —— 一旦休眠掩码生效，下行会用被 XOR 的密钥加密 → 服务端认证失败丢帧。现两处均补 `ensureUnmasked()`。
- **实测（A/B，同机）**：修复前 1 MB/5 MB 下载卡在 302 KB/335 KB、10 MB 不可用；修复后 **10 MB 下载 8.7 s 完成（1.14 MB/s）**、连续 3×3 MB 全部完成、5 MB 上传 3.2 MB/s 正常。
- 定位与验证过程完整记录在 **`docs/PROXY-DOWNLOAD-STALL-ANALYSIS.md`**（含 `TOSHELL_TUNNEL_DEBUG=1` 现场日志与逐条排除）。

### 🩹 其它
- **修掉 `retry_wait` 的口径不一致**：构建侧归一化原来是硬编码 `retry_wait == 0 → 5`，**没读** `implant.retry_wait` —— 也就是设置页把重试间隔配成 5 以外的值时根本不生效（而 `interval`/`jitter` 早就改成"先读配置再回退"了）。现改为同一套逻辑，`implant_defaults` 报给生成载荷页的 placeholder 与实际烘焙进载荷的值同源。
- **发布包补上 `docs/`**：CI（`.github/workflows/release.yml`）与本地打包脚本（`scripts/package_release.ps1`）此前都不把 `docs/` 打进 zip，而包里 README/USAGE 大量链接指向 `docs/EVASION.md`、`docs/LOADERS.md`、`docs/DEPLOY-DOMAIN-CDN.md`（README 的截图也在 `docs/screenshots/`）—— 等于**包内一堆死链**。现在两条打包路径都带上 `docs/`，并把 `docs/EVASION.md`、`docs/LOADERS.md` 加进"包内容校验"清单。
- `internal/server/builder/gate_scan_test.go` 同步 4 参数 `buildTagList`，并新增 `TestBOFIsOptIn`（默认 stub 不得含任何 Beacon 符号）。
- 发版门禁脚本与 CI 校验沿用 v1.3.4（`scripts/e2e_smoke.ps1`、版本/包内容校验、`checksums.txt`）。

### 🧩 DLL 载荷修好了（v1.3.5 的加载器链只有它不是真的）
- **问题（实测）**：`format=dll` 走的是普通 `go build`（`CGO_ENABLED=0`），而生成胶水里 `import "C"` 的文件在 CGO_ENABLED=0 下会被 Go **静默跳过**，产物是一个普通 EXE 改了扩展名 —— 实测 `IMAGE_FILE_DLL=false`、导出目录 RVA=0。也就是说 v1.3.5 给出的"白加黑（DLL 侧加载）""rundll32 侧加载""计划任务 + rundll32"三条链**第一步就失败**。
- **修法**（`internal/server/builder/dll.go`）：
  - `go build -buildmode=c-shared` + `CGO_ENABLED=1` + mingw-w64 gcc，**且要求 gcc 与目标架构一致**（x64 需要 `x86_64-w64-mingw32-gcc`；只有 i686 时会明确报错并给出安装命令，绝不产出一个架构不对的 DLL）；
  - **加载即启动**：Go 的 `init()` 在 c-shared 下会执行 → `go startImplant()`，白加黑不用关心宿主调用哪个导出；可在页面取消勾选（去掉 `autostart` 标签）；
  - **导出名可配**：C 侧 `__declspec(dllexport) void __stdcall <名字>(...)` 包装 → 调 Go 的 `tshEntry`。这样导出名可以填成**宿主期望的系统 API 名**（如 `GetFileVersionInfoW`）而不会与 windows.h 同名声明冲突；386 上再加 `-Wl,--kill-at` 剥掉 `@16` 修饰，`rundll32 payload.dll,Start` 才能按字面名找到导出；
  - 服务端能力接口新增 `dll_available` / `dll_message`，生成载荷页直接显示"本机能不能构 DLL、缺哪个 gcc"。
- **踩坑记录**：cgo 的 preamble 会被编进两个目标文件，把导出函数定义写在里面会 `multiple definition of 'Start@16'`（实测）→ 定义移到单独的 `dllentry.c`；`extern void tshEntry(void)` 声明留在 preamble。
- **实测（本机 386，未执行 DLL）**：`isDLL=true`、`machine=0x14c`、导出表有 **`Start`**（默认）与 **`GetFileVersionInfoW`**（自定义名）；`dll_autostart=false` 时仍导出函数、只是没有 `init` 启动；请求 amd64 时因本机只有 i686 gcc 而**明确报错**（提示 `pacman -S mingw-w64-x86_64-gcc`）。

### 🪟 配套：共享库构建的取舍（如实说明）
- Go 不允许"使用 cgo 的包"同时带 Go 汇编文件（`package using cgo has Go assembly file`），所以 DLL 构建会排除 PEB 汇编（`getpeb_windows_*.s`）与 amd64 直接系统调用（`directsyscall_windows_amd64.{go,s}`），并新增 `directsyscall_windows_amd64_shared.go` 提供接口一致的 apihash 回退实现。
- 代价：**DLL 载荷里没有 PEB 快速解析与直接系统调用**（回退 `LoadLibrary`/`GetProcAddress` + ntdll 导出），功能不变、静态与行为特征略增。需要这两条更强规避路径时用 `exe`/`raw` 格式；`main.go` 的入口也相应拆成 `startImplant()`（DLL 与 exe 共用）+ `entry_exec.go`（`!shared` 的 `main()`）。

### 🩹 顺带修掉的 JSON 响应 bug
- 构建失败时返回的是 `fmt.Sprintf(`{"error":"%s"}`, err)`：只要错误里含换行（编译失败信息几乎必然多行）产出的就是**非法 JSON**，前端 `JSON.parse` 直接抛错、用户只看到"解析失败"而不是真正的失败原因（本次实测踩到）。新增 `writeJSONError`（`json_response.go`）并按此改写构建相关错误响应。

## [v1.3.4] - 2026-09-15

重点：**动态（行为）查杀**排查与本机实测反差、植入端默认行为收敛（不再自动枚举进程查杀软）、pclntab 高信号标识符中性化、启动/心跳节奏参数与服务端配置真正生效、驱动加载前自检、内存执行载荷预检、发版端到端冒烟门禁。

### 🧪 动态查杀排查：先把"到底是什么在拦"钉死
- 本机（装有 **360 安全卫士 + 腾讯电脑管家 + 无边界安全系统**）实测结论：**任何新生成/未签名的 PE 一执行就被拒并删文件**，与载荷里有什么代码无关 ——
  - 一个只有 `time.Sleep(3s)` 的 **Hello-World Go 程序**（1.85 MB，无任何 C2 代码）：`Start-Process` 报 `Access is denied`，随后**文件被删除**；
  - 生成的植入端（windows/amd64，3.66 MB）同样被拒 + 删除；连 `release/implants/` 里历史构建的产物也已被清空；
  - 对照：`notepad.exe` 的副本（微软签名）**可以正常执行**。→ 拦截依据是"未签名/未知 PE + 主动防御策略"，不是某个字符串或某段代码。
- `Microsoft-Windows-Windows Defender/Operational` 里唯一与"C2"相关的记录是 `Behavior:Win32/CommandAndControl.A!ml`（**Behavior: 前缀 = 行为判定**，且是历史样本 TscanPlus 的，不是本项目载荷）；本机 Defender 实时防护处于关闭状态（第三方安全软件接管）。
- 结论（写进本文件以免重复踩）：**本机的"动态查杀"实验环境不具备判别力**。要么在干净 VM（仅 Defender）里跑行为验证，要么先解决"未签名 PE 被策略拒绝执行"这个前置问题（代码签名 / 白加黑加载器 / 由已签名宿主内存加载）。

### 🥷 植入端默认行为收敛：不再自动"枚举进程找杀软"
- **问题**：`gate_windows.go` 的 `evasionInit()` 在**每次启动**都用 `CreateToolhelp32Snapshot` 遍历全系统进程，并与 38 个安全软件/分析工具进程名（含 `360tray`/`huorong`/`qhactivedefense`/`QQPCTray` 等）做 `strings.Contains` 比对。这正是国产杀软主动防御**明确拦截的"对抗安全软件"行为**；它还必须静态导入 toolhelp32 API 并携带这批进程名字符串，绕开 apihash"零 API 明文"的免杀路径 —— 属于"用强行为特征换弱反沙箱能力"。
- **修复**：该逻辑移入 `implant/gate_scan_windows.go`，用构建标签 `evasionscan` 门控；默认编译 `gate_scan_off_windows.go`（空实现）。生成载荷页新增「主动反沙箱进程检测」开关（默认关闭，并在 UI 上写明代价），服务端请求字段 `evasion_scan`。
- **实测（只编译不执行，规避本机拦截）**：默认构建与 `-tags evasionscan` 构建在 windows/386、windows/amd64、`light` 三种档位下均编译通过；二进制里 `360tray`/`huorong`/`qihoo`/`zhudongfangyu`/`vboxservice` 命中数由 0 变为 1~2，体积差约 2~5 KB（即默认载荷**完全不含**这些字符串与逻辑）。

### ⏱ 启动随机延迟与心跳节奏：三个"配置了却无效"的真实缺陷
- **启动随机延迟无法按载荷配置**：Web/API 侧 `BuildRequest` 从来没有 `startup_delay_min/max` 字段（前端 TS 类型里却有），请求里带了也被服务端**静默丢弃**，只能吃服务端全局配置。现已补齐 `startup_delay_min/max` 请求字段并透传到模板渲染；生成载荷页新增「启动随机延迟 (秒)」最小/最大输入框（0 = 用服务端配置）。
- **心跳间隔/抖动被硬编码覆盖**：`createBuilderHandler` 里 `interval==0 → 5s`、`jitter==0 → 2%`，把设置页里配的 60s 心跳悄悄改回 **5s 固定轮询**（最典型的 C2 行为特征）。现改为**优先取服务端配置**（`implant.interval` / `implant.jitter`），配置也没有才回退 60s / 20%。
- **驱动加载失败只说"可能被 HVCI/黑名单拦截"**：`drv_windows.go` 现在捕获 `GetLastError` 并翻译成可定位的结论（`1275` 被内核代码完整性策略/易受攻击驱动黑名单拦截、`577` 证书吊销、`1053` 加载即崩、`1058` 服务被禁用、`1073`/`1056` 服务已存在、`5` 权限不足、`2` 文件缺失……），并说明"1275 这类拦截不会有杀软弹窗，属内核静默拒绝"。
- **可回归**：新增 `internal/server/builder/gate_scan_test.go`（构建标签矩阵、启动延迟渲染、默认模板不得含进程枚举/杀软进程名）——**本机因安全软件拦截新编译的测试二进制无法执行**，需在干净环境或 CI 上跑。

### 🔩 驱动体系：加载前自检（ROADMAP P0-1）
- **`GET /api/v1/drivers` 与 `/drivers/{name}` 现在带自检结论**（新增 `verify` 字段，既有字段全部不动）：`sha256 / manifest_sha256 / hash_ok / signed / signature_checked / signer / blocklisted / blocklist_reason / warnings / errors`。
- **sha256 一致性是硬拦**：`manifest.json` 新增 `sha256` 字段声明期望哈希；上传/加载的驱动与之不一致 → `byovd_load` **直接 400 拒绝下发**，错误里写明"可能被替换/损坏"。这是这条链路上唯一能可靠拦住"文件被换过"的检查（WinVerifyTrust 只能校验磁盘文件，校验不了内存里上传的字节；同名同哈希才复用签名结论）。
- **Authenticode 签名状态**：`WinVerifyTrust(WTD_CHOICE_FILE + WTD_REVOKE_NONE + WTD_STATEACTION_VERIFY→CLOSE + WTD_CACHE_ONLY_URL_RETRIEVAL)` 判签名有效与是否被篡改；签名者走 `CryptQueryObject → CryptMsgGetParam(CMSG_SIGNER_INFO) → CertFindCertificateInStore → CertGetNameString`。目录签名(catalog)的 `.sys` 取不到签名者，只给"签名有效/未签名"结论并如实提示（不伪造结论）。4 秒软超时，超时只警告不拦截、不缓存；结构体大小在 `init()` 断言（x86 52/88、x64 88/32 不一致时立即失败，而不是给一个莫名的 `ERROR_INVALID_PARAMETER`）。
- **易受攻击驱动黑名单提示**：只读本机 `HKLM\SYSTEM\CurrentControlSet\Control\CI\Config\VulnerableDriverBlocklistEnable` + 探测 `%windir%\System32\CodeIntegrity\driversipolicy.p7b`（含 Sysnative，规避 WOW64 重定向）。**不下载、不内置任何名单数据、代码里不写死任何驱动名**，只告诉操作员"策略已启用，名单内驱动会被内核静默拒绝（植入端 `StartServiceW` 报 1275）"。
- **警告 vs 硬错误分流**：未签名/黑名单可能拦截 → 允许下发 + `logging.Warn` + 响应带 `warnings`；只有 sha256 不一致这类硬错误才拒发。新增 `GET /api/v1/drivers/{name}/verify` 单独查询；`List()` 复用同一次读取的字节与已解析的 manifest（不做二次全文件读取），签名结论按 `path+sha256` 缓存（超时结论不缓存，下次重试）。
- **测试**：`internal/server/drivers/verify_test.go` 覆盖哈希一致/不一致/未声明、警告合并、签名者比对、JSON 字段名、`List()` 携带自检结论；签名校验通过可替换的 `signatureCheck` 桩函数完成，**不依赖本机证书链与联网吊销检查**。

### 🧠 内存执行：下发前 PE 预检（ROADMAP P0-2）
- **问题**：`exe_mem`/`dll` 是植入端**同进程内**反射映射，命中硬边界会直接崩宿主（实测：Go 编译的 EXE 因双 Go runtime 必崩；架构不符、.NET 载荷也起不来），而失败信息只有"目标机掉线了"。
- **方案**：服务端新增 `internal/server/builder/pecheck.go`，在 `fileless-exec` 下发前**手写解析 PE 头**（DOS/PE/可选头/节表 + COM 描述符目录 14 = CLR、TLS 目录、重定位表），并用 `.gopclntab` / `\xff Go buildinf:` 特征识别 Go 载荷，然后按宿主会话架构给出 `reject / warn / ok` 三种判定：
  - **reject**（不下发，HTTP 400 + `reasons` + `suggestion` + 精简 `pe_info`）：Go 载荷走 `exe_mem`、架构与宿主不一致（`exe_mem`）、带 CLR 目录（.NET）；
  - **warn**（照常下发 + `warnings`）：有 TLS 回调、无重定位表、donut 转换路径；
  - 高危逃生门：请求带 `force: true` 时 reject 降级为警告，但**日志明确记录"操作员强制下发"**并附带原拒绝原因，便于事后追溯。
- **测试**：`pecheck_test.go` 用代码构造最小 PE 覆盖主要分支（合法 amd64、i386 对 amd64 宿主、带 `.gopclntab`、带 CLR 目录、坏数据），不依赖外部样本文件。

### 🚦 发版门禁：端到端冒烟 + 产物校验（ROADMAP P0-4 / P3）
- **新增 `scripts/e2e_smoke.ps1`**（一条命令、幂等、非 0 退出即阻断发版）：临时端口起一个自建服务端 → `/health`（含 401/404/5xx 的中文区分）→ **鉴权必须生效**（无 Key 访问会话列表必须 401）→ C2 监听端口可连接 → `GET /builders` → **构建三档载荷**（windows/amd64 full、windows/amd64 light、linux/amd64 full，校验 `size`/`sha256` 并下载回来再核对大小与哈希）→ 关键路由存在性（`/drivers`、`fileless-exec`、`screen-stream`；404 = 路由缺失判失败，400/401/403/409 = 存在）→ （可选）真实 Windows 载荷上线 + 下发 `whoami` 拿回执 → 清理进程/临时目录，输出 ✅/⚠️/❌ 摘要。
  - 参数：`-Port` / `-WorkDir` / `-SkipImplant` / `-RequireImplant` / `-KeepArtifacts` / `-ServerExe` / `-ApiKey`。
  - **在装有国产安全软件的机器上会自动降级**：识别"载荷被拒绝执行/文件被删"后只把该环节记为 ⚠️ 并明确打印原因，不死循环、不假装成功；需要严格阻断时加 `-RequireImplant`。
  - 用法与 CI 片段见 `scripts/README.md`。
  - **首次真机执行后修掉一个 PowerShell 5.1 陷阱**：`Invoke-WebRequest -OutFile` **不返回带 `StatusCode` 的响应对象**，脚本原先把空值转成 0，于是"下载其实成功"被误判为 `HTTP 0` 失败（本机与 CI 都复现）。现改为 `-OutFile` 无异常即判定 200，再由文件大小与 sha256 复核。实测本地跑完整脚本：**19 项检查 ❌ 0、⚠️ 3（跳过植入端/已知 500 语义），exit 0**；三档载荷均构建并下载校验通过（windows full 3,655,413B、windows light 2,984,693B、linux full 3,301,769B）。
- **CI（`.github/workflows/release.yml`）**：新增 `e2e-smoke` job（windows runner，`-SkipImplant`）并让打包 job `needs: [web, e2e-smoke]` —— **冒烟不过就不出包**；打包 job 内新增 **`toserver -version` 与 tag 一致性校验**、**发布包内容清单校验**（`toserver`/`implant/main.go`/配置样例/README/USAGE/LICENSE）；新增 `checksums` job 生成 **`checksums.txt`（sha256）** 随 Release 发布（本地 `scripts/package_release.ps1` 同步生成同样的清单）。
- **顺便修掉两处**：① `configs/server.yaml.example`（根目录与 release 两份）里 133 个 **U+FFFD 损坏字符**（早期转码丢字）已重写为干净中文注释，`api_keys` 从标量改为标准列表；② `scripts/package_release.ps1` 补上 **UTF-8 BOM**（含中文注释，PowerShell 5.1 无 BOM 会按 ANSI 解析乱码）。

### 🏷 pclntab 高信号标识符中性化（免杀）
- Go 的 `-s -w` 只去掉符号表与 DWARF，**函数名/文件路径仍在 pclntab 里**。实测默认载荷里可直接搜到 `loadShellcode`、`loadEXEMem`、`reflectLoadPE`、`injectShellcodeHost`、`memexe_windows.go`、`memload_windows.go`、`stomp_windows.go`、`evasionInit`、`gate_windows.go` 等"一看就是 C2 组件"的名字。
- 全部改为中性名（**能力零变化**，两份模板副本同步）：
  `stompShellcode→carveRun`、`moduleStomp→carveModule`、`loadShellcode→runBlob`、`injectShellcodeHost→runBlobInHost`、`loadEXEMem→runMappedImage`、`reflectLoadPE→mapImagePE`、`evasionInit→initGate`、`evasionSuspectDelay→hostDelay`；文件 `stomp_*→carve_*`、`memexe_windows.go→imgexec_windows.go`、`memload_*→blob_*`、`evasion_*→gate_*`。
- 实测（渲染模板后只编译、`-s -w` 关闭以便体检）：上述标识符命中数**全部归零**；`-tags evasionscan` 与默认构建在 windows/386、windows/amd64 下均编译通过。
- 实测（**服务端真实构建 + 字符串体检**，windows/amd64/tcp）：

  | 载荷 | 体积 | `beacon*` | `loadShellcode`/`loadEXEMem`/`reflectLoadPE` | `memexe_windows.go` 等文件路径 | `kgameprotect`/`byovd`/`HVCI`/杀软进程名 |
  |---|---|---|---|---|---|
  | `full` | 3,655,412 | 22（BOF ABI，保留） | 0 | 0 | 0 |
  | `light` | **2,984,692** | **0** | 0 | 0 | 0 |
  | `full` + `evasion_scan` | 3,661,044 | 22 | 0 | 0 | 0 |

  即：对名字敏感的场景用 `light`（体积同时小 18%），全功能档只剩 BOF API 这一项不可去除的 ABI 名字。
- **保留且如实说明**：`BeaconDataParse`/`BeaconOutput` 等 **Cobalt Strike BOF API 名字不能改**（BOF 二进制靠这些名字解析符号，是 ABI 契约），因此 full 档案仍会有 `beacon*` 命中；对名字敏感的场景请用 `light` 档案（`bof_windows.go` 带 `!light`，不参与编译）。

### 🧪 构建可观测：载荷参数写进服务端日志
- 新增两行日志，且**只在这里能看到"真正烘焙进载荷的值"**（前端请求 / 服务端配置 / 默认值三层，任一层都可能覆盖）：
  - `rendering implant: url=… interval=60s jitter=20% startup_delay=2~10s evasion_scan=false profile=full`
  - `compiling implant: os=windows arch=amd64 tags="evasionscan" garble=false go=go1.20.14`
- 排查"配了没生效/载荷里怎么还有这个特征"时，先看这两行，实测已用它确认 `evasion_scan`/`startup_delay` 的请求值确实生效。

### 🔧 其它
- 驱动诊断文案全部写成**不含转义的简单双引号字面量**（用 `" + "` 拼接代替 `\n`），以保证植入端字符串混淆器会把它们编译成 `xd("hex")`，避免 `HVCI`/`ERROR_ACCESS_DISABLED_BY_POLICY` 明文留在载荷里（混淆器对含转义的字面量不做处理）。
- **默认心跳节奏收敛**：`configs/server.yaml.example`（根目录与 release 两份）从 `interval: 5 / jitter: 2` 改为 **`interval: 60 / jitter: 20`** 并写明理由 —— 5 秒固定轮询是最典型的 C2 行为特征；`GET /api/v1/builders` 里的 `jitter` 默认值同步改为 20。

## [v1.3.3] - 2026-09-15

重点：ROADMAP P0 两项（会话掉线抖动、屏幕流/截图可控）、内存模块 EXE 带参执行、平台工具库、BYOVD 驱动可插拔、issue #6 / #7。

### 🧠 内存模块支持 EXE 带参数执行
- 新增 `fileless_exec` 的 **`exe_mem`**：植入端反射式映射 EXE（映射/重定位/导入表）后 `CreateThread` 到入口点，并把 `args` **注入 PEB 命令行**（`RTL_USER_PROCESS_PARAMETERS.CommandLine`），使被执行的 EXE 的 `argv` 真正拿到参数。实测：反射执行测试 PE 后其 `argv` 为 `["tool.exe","mem-hello","42"]`（`argc=3`）。
- 新增 `wait_ms`：等待执行线程结束并回传退出码；0 = 立即返回（后台线程继续运行）。
- 退出保护：对映射镜像 **IAT 里的 `ExitProcess`/`TerminateProcess`/`RtlExitUserProcess` 重定向到 `ExitThread`**，避免载荷退出时带走植入体（局限见下）。
- 架构校验：32 位 PE 无法进 64 位进程时**明确报错**，不再静默失败。
- 前端「内存执行」面板新增 `exe_mem` 选项、`args`（EXE 命令行）、`entry`（argv[0]）与 `wait_ms` 输入，并按 kind 给出提示。
- 修正既有 `exe`（donut）路径：原先 `Thread=0 + ExitOpt=2`，内存执行的程序结束时调用 `RtlExitUserProcess` 会**把植入体一起杀掉**；改为 `Thread=1 + ExitOpt=1`（独立线程 + 只退线程），并支持把 `args` 作为 donut `Parameters`（上限 255 字节，超长直接报错）。
- **已知边界**（写在面板提示与任务输出里）：`exe_mem` 要求与植入体同架构；**不要用它跑 Go 编译的 EXE**（宿主也是 Go，两个 runtime 冲突）；载荷 CRT 内部直接调用的 `ExitProcess` 拦不住（彻底解决需 hook 系统 API），「跑完即退」的工具请走落地执行；内存执行不重定向 stdout，故无控制台输出。

### 🔩 BYOVD 内置驱动换成 kgameprotect（删除 RTCore64.sys）
- **内置驱动替换**：删除 `RTCore64.sys`（MSI Afterburner / CVE-2019-16098，任意内核读写，被微软易受攻击驱动黑名单与几乎所有杀软重点标记），改为内置 **`kgameprotect.sys`**（WHQL 签名 / Microsoft Windows Hardware Compatibility Publisher，AMD64，59,592 字节，SHA-256 `6c1d596d…126ee`，与 [LOLDrivers PR #428](https://github.com/magicsword-io/LOLDrivers/pull/428) 记录一致）。
- **能力定位改为"击杀"**：该驱动设备 `\\.\kgameprotect`，暴露**无鉴权进程终止 IOCTL `0x222048`**（METHOD_BUFFERED + FILE_ANY_ACCESS，入参首个 DWORD 为 PID），驱动内部 `PsLookupProcessByProcessId → ObOpenObjectByPointer(PROCESS_TERMINATE) → ZwTerminateProcess`，因此**不需要调用方持有目标进程权限**即可终止普通杀软/EDR 进程。
- **新增 `byovd_kill` 任务与接口**：`POST /api/v1/sessions/{id}/edr/byovd-kill`（`pid` 或 `process_name`，`driver` 可选），前端杀软对抗页新增「驱动击杀」入口与目标输入。
- **能力变化（如实说明）**：kgameprotect 只提供进程终止、**没有任意内核读写**，因此"用驱动改 EPROCESS.Protection"的 PPL 清除路线**已移除**；`ppl_kill` 只保留**句柄窃取**路线，对 PPL 保护进程（如 Defender 的 MsMpEng）无效时会有明确提示。
- 前端文案与排版一并整理：BYOVD 区块改为「驱动说明 + 内置驱动一键加载/卸载 + 驱动击杀 + 自定义 .sys 上传」四段式，去掉原先那段与实现不再匹配的 RTCore64 长文与挤在一行的排版；About/USAGE 同步更新。


### 🚫 不再内置任何 BYOVD 驱动（改为操作员自备）
- **移除 kgameprotect.sys**（连同上一版的 RTCore64.sys）：内置驱动的代价是**载荷与服务端里都带驱动名/IOCTL 明文**，而 AV/EDR 普遍按易受攻击驱动名做规则 —— 实测改动前载荷里可直接搜到 `kgameprotect` ×5 与 `\\.\kgameprotect`。现在发布包与二进制里**不含任何驱动**。
- **驱动目录改为运行期扫描 + manifest**：`drivers/`（发布包同目录）与 `data/drivers/` 下的 `*.sys` 由 `/api/v1/drivers` 实时列出（SHA-256 现算），同目录 `manifest.json` 声明 `device/service/ioctl/purpose`；没有 manifest 也会列出，只是元数据留空（前端提示补全）。
- **植入端不再内置任何驱动默认值**：设备名/服务名/终止 IOCTL 全部由服务端在任务数据里下发；缺参数时明确报错（不再回退到某个内置驱动名）。同时把 `handleBYOVD*` / `byovdKillByPID` 等**高信号函数名改成中性名**（`handleDrvLoad/Unload/Kill` / `drvXferPid`），减少 Go pclntab 里的明文特征。
- **服务端新增会话级驱动档案**：`byovd_load` 可带 `name/device_name/kill_ioctl`，服务端登记后 `byovd_kill` 直接复用（也可在请求里显式带 `device`/`ioctl`）；前端「杀软对抗」页改为"服务端 drivers/ 目录 + 上传 .sys"，并新增设备名/服务名/终止 IOCTL 三个输入框。
- **合规**：`THIRD-PARTY-NOTICES.md` 相应改写为"本项目不再内置任何驱动；使用者自行提供并自负合规责任"。
### 📡 会话稳定性：不再「离线几秒又在线」（ROADMAP P0-1）
- **判活阈值强制留余量**：实际超时 = `max(listener.heartbeat_timeout, 3 × 实测心跳间隔)`，并在启动日志里写明「margin 3x」。此前 `heartbeat_timeout=60s` 与心跳间隔 60s 几乎零余量，任何一次心跳迟到（调度抖动/网络排队/休眠唤醒）都会被判离线，下一个心跳又恢复，前端表现为闪断。
- **按会话自适应**：会话运行中采样实测心跳间隔（只向上立即生效、向下缓慢回收），因此构建时可自定义 `interval` 的载荷也按自己的节奏判活，不再依赖全局配置猜。
- **首周期保护**：会话刚上线、还没采样到节奏时阈值放宽到 2 倍基准，避免第一个心跳刚好踩线被判死。
- **判定统一**：TCP / HTTP 轮询 / MQTT 三个监听器的判活都改为走 `Session.IsAlive()`（此前各自用 10s ticker + 固定阈值，且窗口误差达 10s），扫描周期调整为 5s。
- **广播去抖**：`session_offline` 延迟 15s 观察窗广播，期间会话重连则**不发任何事件**（消除「离线→在线」闪烁），只有持续失联才广播离线；重复注册不再重复广播 `session_online`，上线 webhook 也随之不再重复推送。
- 实测验收：60s 心跳（jitter 5s）的植入端连续运行 220s，**零次状态抖动**；杀掉植入端后按 3 倍间隔（3m1s）判死并广播一次 `session_offline`。

### 🖥 屏幕流 / 截图参数化与限速（ROADMAP P0-2 部分）
- **参数化**：屏幕流与截图支持 `fps`(1-10) / `quality`(20-95) / `max_kbps`(带宽上限) / `monitor`(多显示器单选) / `max_width`(缩放宽度)，服务端校验钳制后透传植入端；`POST /sessions/{id}/screen-stream` 与 `POST /sessions/{id}/screenshot` 均接受这些参数。
- **带宽自适应**：植入端按秒统计实际发送量，超过 `max_kbps` 时先降 JPEG 画质、再降帧率并限宽，带宽有余量时逐级恢复；默认帧率由固定 1.25fps 提升到可选 1-10fps，屏幕流默认 JPEG。
- **服务端限速/帧合并**：新增帧限速器，超过会话期望帧率的帧直接丢弃（前端只需要最新帧），硬上限 10fps，并在丢弃累计时输出诊断日志。
- **明确的失败提示**：捕获失败时立即回传带原因的 error 帧（锁屏/无交互桌面/Headless），前端展示原因而不是一直「等待画面」；收到正常帧后自动清除错误提示。
- **前端**：屏幕流面板新增「画质参数」面板（帧率/画质/带宽/显示器/缩放宽度）与分辨率显示。
- 实测验收：真实植入端截图 `max_width=640` → 640×360 JPEG 约 21KB（原始 2560×1440 约 343KB，体积降到 1/16）；`monitor=1` 单选显示器生效；屏幕流任务回执确认 `fps=5 quality=60 max_kbps=1200` 已下发，WS 侧可见真实 JPEG 帧。

### 🔔 通知与一键上线
- **飞书通知修复（issue #7）**：各平台按自己的消息结构推送——飞书 `msg_type`+`content.text`、企业微信 `msgtype`+`text.content`、Slack `text`、Discord `content`、钉钉 markdown、其它通用 JSON；新增飞书 body 内 `timestamp`+`sign` 加签。判定结果同时解析响应体业务码（飞书 `code≠0`、钉钉/企业微信 `errcode≠0` 均判失败并给出平台原话），不再出现「HTTP 200 显示成功但消息没发出去」。
- **一键上线命令**：下载地址改为服务端按配置解析（`public_host` 优先，其次控制台访问地址 / 载荷 `server_url` 主机 / 本机内网 IP，不可达时显式告警），不再取控制台自身的 `localhost`；新增 Windows 6 种 / Linux 6 种免杀上线命令变体（PowerShell -enc、BITS、HttpClient、certutil、bitsadmin、curl.exe / curl-wget、wget、busybox、python3、规避 noexec、setsid）。

### 🧰 C 植入端工具链探测（issue #6）
- mingw gcc 探测改为「配置 → 环境变量 → 服务端同目录便携工具链 → 常见安装目录 → PATH → **Windows 注册表 PATH**」逐级查找，并用 `gcc -dumpmachine` 校验目标架构；解决「gcc 已加入系统环境变量但服务端仍显示无 gcc」（进程环境是旧快照）与「32 位 gcc 静默编译 amd64」两个问题。
- 新增配置项 `builder.mingw_gcc_path`；garble 可用性改为一次极小真实构建探测（此前只查 PATH，会出现「显示可用但构建必失败」）。

### 🎛 前端可读性
- 屏幕流参数面板在中文名后标出接口字段名（`fps` / `quality` / `max_kbps` / `monitor` / `max_width`），并补范围与悬浮说明，避免"只有一个中文名不知道对应哪个参数"。
- 杀软对抗页 BYOVD 区块重排为「驱动说明 / 内置驱动一键加载与卸载 / 驱动击杀 / 自定义 .sys 上传」四段式，驱动信息（设备、服务名、IOCTL、SHA-256、签名者）来自 `/drivers` 接口，不再把长说明挤在一行。

### 🔢 版本
- 全量版本号更新为 **1.3.3**（服务端 `-version`、Web、About、README、USAGE、部署脚本、打包脚本、CDN 指南），CI 的 `main.version` 改为跟随 tag（`${GITHUB_REF_NAME#v}`），避免每次发版手改 workflow。

### 🚀 一键部署脚本（发布包自带）
- 新增 **`install.ps1`（Windows）/ `install.sh`（Linux、macOS）**；`deploy.bat` / `deploy.sh` 变为调用它们的入口（双击 `deploy.bat` 即可，不用记参数）：
  1. **环境检测**：服务端二进制（并打印 `-version`）、配置文件（缺失自动生成）、`data/` 可写、磁盘剩余空间、**控制台端口与监听端口占用**（正确区分 `listener.port` 与 `database.port`）、Go 工具链版本、`GOPROXY` 可达性、UPX（随包自带）、garble、mingw gcc（含 32/64 位提示）；
  2. **按需在线安装**：Go 缺失或过旧时从 go.dev 官方源下载并**校验官方 SHA-256**，解压到 `./.tools/go`（Windows 为 `%LOCALAPPDATA%\ToShell\tools`）并写入 PATH；`-WithGarble` 装 garble；`-WithMingw` 在 Windows 上尝试用 winget/choco 装 MSYS2/MinGW；`-OpenFirewall` 用 netsh 放行端口（需管理员）；
  3. 末尾给出「通过 / 警告 / 失败」汇总与「必须处理 / 建议处理」清单，随后可直接启动服务端并打印控制台地址。
- 安全设计：默认**不改动系统**（每步询问，`-Check` 只检测）；所有在线下载均做 SHA-256 校验，失败即删除并报错；脚本以 UTF-8 BOM 存盘，避免 PowerShell 5.1 按 ANSI 解析导致乱码/语法错误。

### 📦 发布包修正
- **移除包内残留的 `RTCore64.sys`**：v1.3.3 首次打包时 `release/drivers/RTCore64.sys`（git 跟踪的另一份副本）仍被 CI 打进 zip，与「删除 RTCore64」目标不符；现已删除，改为随包提供内置驱动 `kgameprotect.sys` 副本 + `release/drivers/README.md`（写明 SHA-256、签名者、设备名、IOCTL 与离线复核命令），便于操作员加载前自行核对。
- CI 与本地 `scripts/package_release.ps1` 同步：`install.sh` / `install.ps1` 一并打进包。

### ⚖️ 开源许可补齐
- 补回丢失的 **`LICENSE`（MIT）**：README 一直标注并链接 `LICENSE`，但仓库里没有该文件（链接 404、GitHub 侧识别不到许可）。现补回**纯净的 MIT 全文**（不掺别的文字，保证 GitHub 正确识别为 MIT），README 加 MIT 徽章；授权使用声明单独放在新增的 **`DISCLAIMER.md`**（中英双语：仅限授权测试/红队演练/自建实验环境，禁止未授权用途）。
- 新增 **`THIRD-PARTY-NOTICES.md`**：集中声明发布包内**不受 MIT 覆盖**的第三方组件——**UPX**（GPL-2.0-or-later + 压缩产物例外，`COPYING`/`LICENSE` 已随包放在 `upx/` 目录内）、内置 **`kgameprotect.sys`**（第三方 WHQL 签名驱动，版权归原权利人，附哈希/来源/移除承诺）、Go 模块依赖清单（BSD/MIT/EPL 等）与 `data/` 数据说明；并说明 `RTCore64.sys`/`dbutil_2_3.sys` 自 v1.3.3 起不再捆绑。
- CI 与 `scripts/package_release.ps1` 把 `LICENSE` 与 `THIRD-PARTY-NOTICES.md` 一并打进发布包（此前 zip 内含 UPX 却没有任何许可文本）。
### 📮 联系方式
- README 新增「联系方式 / Contact」：作者、GitHub、邮箱 **qingshan@88.com**、Issue 入口与安全/滥用报告渠道（并说明"使用问题先提 Issue、商务合作与漏洞披露走邮件"）；顶部信息行补邮箱。
- `SECURITY.md` 的报告渠道具体化：邮箱 + GitHub Security Advisories 私密报告入口，并说明建议附上的材料（影响版本/复现要点/影响面/披露时间线）。
- `USAGE.md` 新增「七、联系方式与支持」（原免责声明顺延为八），发布包内的 `release/README.md` 也补了联系表（用户实际先看到的是包内 README）。
### ✅ 实测验收（本轮已跑过的真实验证）
- **会话抖动**：60s 心跳（jitter 5s）的植入端连续运行 220s → 状态**零抖动**；杀掉植入端后按 3m1s（3 倍间隔）判死并只广播一次 `session_offline`；启动日志可见 `Session heartbeat timeout: 3m0s (implant interval 1m0s, margin 3x)`。
- **屏幕流/截图**：`max_width=640` → 640×360 JPEG 约 21KB（原始 2560×1440 约 343KB）；`monitor=1` 单选显示器生效；屏幕流回执确认 `fps=5 quality=60 max_kbps=1200` 已下发且 WS 侧可见真实 JPEG 帧。
- **内存执行 EXE 带参**：反射执行测试 PE 后其 `argv` 为 `["tool.exe","mem-hello","42"]`（`argc=3`）——参数注入生效；32 位 PE 注入 64 位植入体被明确拒绝。
- **webhook**：真植入端上线触发通知，假飞书收到 `{"msg_type":"text","content":{...}}` 返回 `code=0`；同一地址强发旧通用 JSON 时被正确判为失败并显示 `19002` 原因。
- **驱动**：`kgameprotect.sys` 本地复算 SHA-256 与 LOLDrivers PR #428 记录一致、`Get-AuthenticodeSignature` 为 **Valid**（Microsoft Windows Hardware Compatibility Publisher / WHQL）；`/api/v1/drivers` 返回 `purpose=kill, device=\\.\kgameprotect, ioctl=0x222048`。
- **模板构建矩阵**：变更后 windows/amd64 full、windows/amd64 light、linux/amd64 full 三档均构建成功；`internal/server/builder/implant` 与 `release/implant` 全量模板 MD5 一致。

### ⚠️ 本轮已知边界（未修，已列入 ROADMAP P0）
- `exe_mem` 下**载荷自行退出会带走植入体**（载荷 CRT 内部调用 `ExitProcess` 拦不住）；**Go 编译的载荷不能这样跑**（双 runtime 冲突）；内存执行不重定向 stdout。
- BYOVD 换成 kgameprotect 后**失去任意内核读写**，**PPL 保护进程杀不掉**（`ppl_kill` 仅剩句柄窃取路线）。
- 本机 AV 会拦截新编译的 **386 位 Go 载荷**（换文件名亦然），32 位链路未能本机实测。
- garble 与 Go 版本不兼容（garble v0.16 要求 Go ≥ 1.26，本机 go1.25.0），混淆选项在升级 Go 前不可用（界面已如实提示）。
- **未在本机加载内核驱动**：驱动加载与真实击杀由操作员在授权环境实测。

## [v1.3.2] - 2026-09-14

重点：Web 控制台防资产测绘、配置写入可靠性、跨平台载荷构建修复（对应 issue #1 / #2）。

### 🛡 Web 控制台防资产测绘（issue #1）
- **基础认证前置门槛**：新增 `web.*` 配置（`basic_auth_enabled` / `basic_auth_user` / `basic_auth_password`(bcrypt) / `unauth_mode` / `decoy_title` / `allow_cidrs`），在控制台与全部管理 API 前加一道认证，阻止 Fofa/Quake/Hunter 等测绘引擎抓取收录；设置页「安全 → 防资产测绘」可视化配置，保存即热生效。
- **未认证响应双模式**：`basic` = 401 + 认证挑战（浏览器弹框，前端照常可用，默认）；`disguise` = 纯 404 伪装（不泄露任何 C2 特征）。
- **隐蔽入口**：disguise 模式下浏览器无法弹认证框（服务端不返回 401 挑战，且浏览器不会把 URL 内嵌凭据带到 JS/CSS 子资源请求），新增 `GET /__gate`：
  - `/__gate?k=<stealth_key>` 带密钥直接进入（可书签，无需输入）；
  - `/__gate` 返回 401 挑战，浏览器弹框输入控制台凭据即可进入；
  - 两者都只种下 HttpOnly 入口 Cookie（30 天），之后前端与 API 凭 Cookie 通行；`/` 与其他任何路径依旧 404 伪装。
- **不破坏业务**：植入端 `/api/v1/implant/*`（注册/心跳/结果/一条命令上线载荷/UAC 一次性载荷）完全豁免；已持有 API Key / JWT 的脚本、AI 副驾驶与 MCP 调用继续放行；C2 监听器端口不受影响。
- 附带加固：`/api/v1/health` 纳入防护（原先 200 响应是测绘指纹）、`robots.txt` 拒绝收录、入口密钥用 hex 生成（base64 的 `+` `/` 放进 URL 查询串会被解析坏）。

### ⚙️ 配置写入可靠性（issue #2 第一部分）
- **原子写 + 读-改-写**：配置保存改为 YAML 节点树「只改目标 key → 同目录临时文件 fsync → rename 原子替换」，不再使用 `viper.WriteConfig()`。修复点：不再丢字段、**不再抹掉手工维护的注释与字段顺序**、写入中途中断不会损坏配置。
- **凭据必须落盘**：首次启动生成的 admin 密码 / JWT key / 监听加密 key 若写入失败，将**直接终止启动并打印配置路径**（此前只打 WARNING 继续运行，导致每次重启都重新生成随机密码 → 用户被永久锁在门外）；配置文件不存在时自动创建（含父目录）。
- 启动日志打印实际使用的配置路径，避免"改了 A 文件、服务端读的是 B 文件"这类排查困难。
- 修复设置页保存破坏 API Key 的事故：前端脱敏回显值（`Qing****2026`）曾被当作新密钥整组写回，现前端不再回传该字段、后端忽略含 `****` 的条目。
- 测试新增 14 项（auth 10 + config 4：伪装/挑战/凭据/植入端豁免/API Key 放行/CIDR/入口 Cookie、注释保留、缺文件创建、示例文件保护）。

### 🔧 跨平台载荷构建修复（issue #2 第二部分）
- **非 Windows full 档构建失败**：`stompShellcode` 仅存在 `windows && !light` 与 `light` 两个实现，macOS/Linux 的 full 档报 `undefined: stompShellcode`；补 `!windows && !light` 空实现。
- **非 Windows light 档编译失败**：`features_unix.go` / `injection_unix.go` / `screen_stream_unix.go` 构建标签只写了 `!windows`，与 `features_stub_light.go` 重复定义；补齐 `&& !light`。
- 实测验收：`{windows,linux,darwin} × {amd64,arm64} × {full,light}` 构建矩阵全部通过（此前仅 Windows 可用）。

### 🧪 工程
- 新增本地打包脚本 `scripts/package_release.ps1`（复刻 CI 布局，输出 6 平台 zip）；CI `-ldflags` 版本号同步。

## [v1.3.1] - 2026-09-08

重点：Agent 执行可靠性重构、会话实时事件推送、Web 控制台体验优化。

### 🤖 Agent 执行可靠性
- **全原子工具面**：命令/文件/进程/凭据/截屏/插件/内存加载等一次性工具全部原子化（服务端自动等待，一次调用直接返回最终结果）；agent 工具清单移除 `task_submit/task_result/task_wait/run_command`，杜绝编造 task_id 引发的 task not found 死循环。
- **信息收集收敛**：侦察/枚举类请求按固定清单一次收齐 → 命令级去重（同命令只下发一次，重复调用回放结果）→ 结构化情报报告收尾；不再重复刷命令、不再空转到轮数上限后只给工具清单。
- **建议/咨询类分流**：只要「建议/思路/方案」不执行时只做轻量取材（session_context/attack_suggest）直接输出可执行方案，不自动展开侦察链；会话在线状态只信工具返回值，不再臆断掉线。
- **短消息纯聊**：极短输入（如「1」「好」）走独立纯聊通道（无工具、token 封顶、一两句回应），不再触发长篇执行回复。
- **剧本 AI 建议补发**：剧本完成后的 AI 分析生成较慢或超限时先出兜底摘要，analysis 晚到仍会补发正式建议；服务端分析超时放宽至 90s。

### 🌐 Web 控制台
- **Agent 执行内联**：移除副驾驶页独立 Agent 状态条/计划面板，执行过程以带 icon 的日志行（🎯/🔧/✅/❌）内联进聊天气泡，随执行实时滚动并可随历史消息保存。
- **会话列表实时刷新**：TCP/HTTP/WS/MQTT/relay 监听器的上线/下线/复活统一广播 WS 事件，Sessions 页即时更新（此前仅 10s 轮询兜底）；副驾驶侧栏会话列表 10s 静默刷新。

### ⚙️ 稳定性 / 工程
- **植入端心跳隔离**：心跳改异步入队，绝不阻塞主读循环（消除长任务期间掉线/network error）；服务端心跳超时可配（`listener.heartbeat_timeout`），任务运行中按 busy 宽限 ×3 判活。
- **原子 exec 工具（TaskOrchestrator）**：下发命令由服务端统一创建→推送→等待→归位，结果与命令一一对应。
- **新增剧本** `capability-assess`（原子 exec 链快速评估目标能力）；新增 `scripts/smoke.sh` 核心链路冒烟回归脚本（release gate）。
- i18n：修复侧边栏缺失的 `nav.settings` 键；时间线/轨迹结构化展示与审计保留。

---

## [v1.3.0] - 2026-09-07

大版本：Agent 智能升级、安全加固、Web 多语言与 Agent 控制台、工程化与稳定性。

### 🧠 Agent 智能
- **目标驱动执行**：Agent 收到复杂/多步目标会先输出【执行计划】并逐步推进；run 记录 objective 与计划进度，跨消息保持（会话记忆续接）。
- **上下文压缩**：历史过长时保留 system + 最近 14 条，更早的工具结果折叠为一行摘要，防止长任务 token 爆炸。
- **动作审计**：每次工具调用写结构化日志（component=agent-audit：run/tool/args/成败），动作可追溯。
- （此前 v1.2.1 已具备：异步不阻塞、SSE 流式、连续记忆、自主提权闭环、失败刹车。）

### 🛡 安全加固
- **API Key 一键轮换**：设置页轮换生成新密钥（仅一次性展示并复制），支持整组替换/删除/脱敏展示。
- **密钥环境变量覆盖**：`TOSHELL_AUTH_JWT_KEY` / `TOSHELL_AUTH_API_KEYS` / `TOSHELL_LISTENER_ENCRYPTION_KEY` / `TOSHELL_AI_API_KEY` 等可用环境变量注入敏感配置。
- 登录防爆破锁定（此前已具备：5 次失败锁 5 分钟）。

### 🌐 Web 多语言 + Agent 控制台
- **i18n（中/英）**：新增语言切换（顶栏与登录页），导航/侧栏/页头/登录页双语；字典可扩展。
- **Agent 控制台视图**：副驾驶页顶部显示当前 run 的目标、执行计划步骤与运行状态，任务结束自动收起。
- 浅色主题（此前已具备的 CSS 变量与切换按钮保持可用）。

### ⚙️ 工程 / 稳定性
- **版本号升级至 v1.3.0**；README/USAGE/本文件同步。
- **CI**：`check-latest` 修正 Go 工具链；构建时 `-ldflags` 注入 `version/commit/buildTime`（`-version` 可溯源）。
- **任务幂等**：Complete/Fail 对已终态任务忽略重复结果帧，杜绝重连补发导致的重复副作用。

### 🧪 测试
- Agent 计划解析、上下文压缩单测；既有 SSRF/工具/状态机等测试全通过。

### ⏳ 未纳入 v1.3.0（规划 v1.4+，详见 [ROADMAP.md](ROADMAP.md)）
- 高阶红队能力（内网探测/端口扫描/共享枚举、PsExec/WMI 横向、NTLM PTH）**不做植入端内置**，改由服务端工具库 + 远程加载（`remote_download`→`plugin_load`/`fileless_exec`）实现，保持植入端轻量。
- 多 Agent 编排委派、Agent 分层记忆持久化到 sqlite、轨迹时间线回放面板。

## [v1.2.1] - 2026-08-28

本次更新的核心是把「指令式的 AI 副驾驶」升级为「真正自主的 Agent」，并配套一批任务执行稳定性的修复。

### ✨ 自主 Agent（新特性）

- **异步自主执行（不阻塞对话）**
  - 交代任务后立即返回 `run_id`，后台 goroutine 自主完成完整 ReAct 循环（侦察 → 行动 → 等结果 → 复盘）；
  - 支持**取消**、**并发上限**（`ai.agent_concurrency`，默认 2）、超出排队。

- **SSE 流式思考可见**
  - agent 的推理（reasoning_content）与每步工具执行，经 SSE 事件流实时推送前端；
  - 前端展示「思考中」、打字机光标、工具轨迹滚动。

- **连续上下文记忆**
  - 同一 agent 会话跨消息追加记忆（`session_id` 续接），agent 记住全部历史判断，能持续规划。

- **System 提示真正生效**
  - 修复此前 `RunAgent` 未注入系统提示的问题，现在注入完整角色 + 方法论（自主提权闭环、失败恢复、只输出结论与建议、联网搜索约定）。

- **只输出结论与建议**
  - 最终答复聚焦【现状】+【建议】+【为何】，不再大段堆砌原始结果；已执行步骤摘要优化。

- **审慎决策 + 失败刹车**
  - 提权等高风险操作**先评估后谨慎行动**，不再一提提权就无脑连发工具；
  - 工具连续失败 ≥3 次自动**强制收敛**，输出建议而非无限重试；
  - **严禁**对不存在/不匹配的工具执行内存注入（避免崩溃植入端）。

### 🛠 稳定性修复

- **任务结果乱序修复（`clearResultCache`）**
  - 根因：服务端重启后 task.ID 复用旧结果缓存，导致任务输出错位（如 `whoami` 返回 `systeminfo`）；
  - 修复：植入端每次重连清空结果缓存。

- **任务/命令超时保护**
  - 植入端所有任务（含重活 plugin_exe/BOF 等）强制超时（轻 90s / 重 180s），不再无限占住 worker，任务不卡在 `sent`。

- **串行防错乱**
  - agent 每轮**只执行一个工具**，结果与任务一一对应，不再并发串联。

- **task_wait 短路**
  - 等待不存在任务或会话离线时**立即返回错误**，不再空转到超时（避免 network error）。

- **前端轮询兜底**
  - 轮询 `status()` 作为可靠主路径，SSE 仅作实时增强；SSE 错误**静默**，不再覆盖已显示内容。

### ⚙️ 其它

- **启动随机延迟修复**：反沙箱延迟从 25s/15s + 0~20s 降到 5s/3s + 0~3s，默认 5~30 秒调为 2~10 秒，上线时间从约 50s 降到约 2s。
- **版本号升级至 v1.2.1**，README / USAGE 更新自主 Agent 说明与更新日志。

### 🧪 新增测试

- SSRF 防护（拒绝内网/回环/保留地址）
- 工具元数据推断（platform/arch/usage/kind）
- `isRiskyTool` 权限判定
- run 状态机、并发信号量

---

## [v1.2.0] - 2026-08-27
- AI 副驾驶（LLM ReAct，30+ 工具），自动注入在线会话上下文、连续编排「侦察→行动→等结果→复盘」；支持 Markdown 结构化输出。
- 权限模式与操作审批（全自动 / 正常模式，影响会话的操作执行前需用户确认，任务流除外）。
- 任务流（剧本）统一：副驾驶任务面板与「任务模板」页同源，可编辑/删除；一键执行跑完自动 AI 总结。
- 多通道监听（TCP / HTTP / WebSocket / MQTT），监听列表实时统计在线会话数。
