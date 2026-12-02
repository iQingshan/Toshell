package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"toshell/internal/common/tunnel"
	"toshell/internal/common/types"
	"toshell/internal/server/config"
	"toshell/internal/server/intel"
	"toshell/internal/server/logging"
	"toshell/internal/server/mcp"
	"toshell/internal/server/plugin"
)

// ─── AI 副驾驶：MCP 工具端点 ────────────────────────────────────────
// 暴露会话上下文 / 情报查询 / 任务下发等工具，供 LLM 或外部 MCP 客户端调用。
// 简化实现：GET /api/v1/mcp/tools 返回工具清单；POST /api/v1/mcp/tools/{name} 执行。

// mcpToolsHandler 返回工具清单。
//
// v1.4.0 起清单**由工具注册表派生**（`internal/server/mcp` 是唯一元数据来源），不再维护
// 本文件里的 `mcpToolList`。输出保持向后兼容：仍是 `{tools:[{name,description,parameters}],count,notice}`，
// 每条额外补 `level`（read/confirm/danger 风险等级）与 `schema`（JSON Schema，可选），
// 客户端可据此渲染风险提示或做参数校验。
func (s *Server) mcpToolsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	type toolView struct {
		Name        string                 `json:"name"`
		Description string                 `json:"description"`
		Parameters  []string               `json:"parameters"`
		Required    []string               `json:"required,omitempty"`
		Level       string                 `json:"level"`
		Schema      map[string]interface{} `json:"schema,omitempty"`
	}

	reg := mcp.Default()
	defs := reg.All()
	views := make([]toolView, 0, len(defs))
	for _, d := range defs {
		views = append(views, toolView{
			Name:        d.Name,
			Description: d.Description,
			Parameters:  d.ParamNames(),
			Required:    d.RequiredNames(),
			Level:       d.Level.String(),
			Schema:      d.JSONSchema(),
		})
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"tools": views,
		"count": len(views),
		"levels": map[string]int{
			"read":    len(reg.ByLevel(mcp.LevelRead)),
			"confirm": len(reg.ByLevel(mcp.LevelConfirm)),
			"danger":  len(reg.ByLevel(mcp.LevelDanger)),
		},
		"notice": "AI 副驾驶工具端点：POST /api/v1/mcp/tools/{name} 调用；对外 MCP 协议服务见配置 mcp 段（默认关闭，仅回环 + 只读白名单）",
	})
}

// mcpToolInvokeHandler 执行指定工具。
func (s *Server) mcpToolInvokeHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	name := strings.TrimPrefix(r.URL.Path, "/api/v1/mcp/tools/")

	var params map[string]string
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&params)
	}
	if params == nil {
		params = map[string]string{}
	}

	result, err := s.invokeTool(name, params)
	if err != nil {
		// 参数非法（如 plugin_upload 的插件名不合法）返回 4xx，其它执行错误保持 404。
		// 用 JSON 编码而不是拼接字符串：错误消息里可能带引号/反斜杠（来自用户输入）。
		status := http.StatusNotFound
		if errors.Is(err, plugin.ErrInvalidName) {
			status = http.StatusBadRequest
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	json.NewEncoder(w).Encode(result)
}

// invokeTool 执行一个 MCP 工具（AI 副驾驶与 MCP 端点共用）。
// invokeTool 是 AI 副驾驶与 MCP 工具调用的**唯一入口**，这里做 panic 隔离（issue #21-5）。
//
// 为什么在这里：以前工具实现里的空指针/越界会直接把整个服务端带走（用户反馈“AI
// 操作时有概率把服务端打挂”）。包一层 recover 后，单个工具崩溃只会变成一条带工具名
// 的中文错误，服务端继续活着（同一 run 里模型还能换路）。
func (s *Server) invokeTool(name string, params map[string]string) (out interface{}, err error) {
	defer func() {
		if r := recover(); r != nil {
			logging.Error("mcp", "工具 %s 执行时 panic（已隔离，服务端未受影响）：%v", name, r)
			out, err = nil, fmt.Errorf("工具 %s 执行异常（已隔离，服务端未受影响）：%v", name, r)
		}
	}()
	return s.invokeToolUnsafe(name, params)
}

func (s *Server) invokeToolUnsafe(name string, params map[string]string) (interface{}, error) {
	switch name {
	case "intel_query":
		kind := params["kind"]
		store := intel.Get()
		if kind != "" && kind != "all" {
			return map[string]interface{}{"items": store.ListByKind(kind)}, nil
		}
		return map[string]interface{}{"items": store.List()}, nil
	case "session_list":
		sessions := s.sessionMgr.List()
		type sessBrief struct {
			ID       string `json:"id"`
			Hostname string `json:"hostname"`
			OS       string `json:"os"`
			Listener string `json:"listener"`
			Status   string `json:"status"`
		}
		out := make([]sessBrief, 0, len(sessions))
		for _, sess := range sessions {
			if sess == nil || sess.Info == nil {
				continue
			}
			out = append(out, sessBrief{
				ID: sess.Info.ID, Hostname: sess.Info.Hostname, OS: sess.Info.OS,
				Listener: sess.Info.Listener, Status: sess.Info.Status,
			})
		}
		return map[string]interface{}{"sessions": out, "count": len(out)}, nil
	case "session_context":
		sid := params["session_id"]
		sess, err := s.sessionMgr.Get(sid)
		if err != nil || sess == nil || sess.Info == nil {
			return nil, fmt.Errorf("session not found: %s", sid)
		}
		info := sess.Info
		tasks := s.taskMgr.ListBySession(sid)
		sort.Slice(tasks, func(i, j int) bool { return tasks[i].CreatedAt.After(tasks[j].CreatedAt) })
		recent := []map[string]interface{}{}
		for i, t := range tasks {
			if i >= 5 {
				break
			}
			recent = append(recent, map[string]interface{}{
				"task_type": t.TaskType, "command": t.Command,
				"status": t.Status, "output": summarizeOutput(t.Output, 200),
			})
		}
		return map[string]interface{}{
			"session_id": info.ID, "hostname": info.Hostname, "os": info.OS,
			"arch": info.Arch, "username": info.Username, "listener": info.Listener,
			"status": info.Status, "recent_tasks": recent,
			// 显式说明"这里是摘要不是全文"：recent_tasks[].output 是每条任务输出的前 200
			// 字符，属于上下文概览字段；不写清楚的话，模型会把摘要当成任务的完整输出。
			"recent_tasks_note": "recent_tasks[].output 只是每条任务输出的**前 200 字符摘要**（不是完整输出）：" +
				"需要完整内容请用 task_result/task_wait 取该 task_id 的结果，或对已外置的结果用 result_read 按句柄回读。",
		}, nil
	case "task_submit":
		sid := params["session_id"]
		cmd := params["command"]
		if sid == "" || cmd == "" {
			return nil, fmt.Errorf("session_id and command required")
		}
		task, err := s.taskMgr.CreateCommand(sid, cmd, nil, 60)
		if err != nil {
			return nil, err
		}
		if err := s.listener.PushTask(sid, task); err != nil {
			logging.Warn("api", "MCP task_submit push failed: %v", err)
			// 推送失败不致命：任务已创建，心跳轮询会取走
		}
		return map[string]interface{}{"task_id": task.ID, "status": "pushed"}, nil
	case "task_result":
		tid, err := strconv.ParseUint(params["task_id"], 10, 64)
		if err != nil || tid == 0 {
			return nil, fmt.Errorf("invalid task_id")
		}
		t, err := s.taskMgr.Get(tid)
		if err != nil || t == nil {
			return nil, fmt.Errorf("task not found: %d", tid)
		}
		return map[string]interface{}{
			"task_id": t.ID, "task_type": t.TaskType, "command": t.Command,
			"session_id": t.SessionID, "status": t.Status,
			"output": taskOutput(t), "output_bytes": len(t.Output), "error": t.Error,
			"exit_code":  t.ExitCode,
			"created_at": t.CreatedAt, "completed_at": t.CompletedAt,
		}, nil
	case "task_wait":
		tid, err := strconv.ParseUint(params["task_id"], 10, 64)
		if err != nil || tid == 0 {
			return nil, fmt.Errorf("invalid task_id")
		}
		// 任务不存在：立即返回错误，绝不空转到 timeout。
		// 否则 agent 等一个编造/已删除的 task_id 会卡满 timeout（前端 fetch 超时报 network error）。
		t, gerr := s.taskMgr.Get(tid)
		if gerr != nil || t == nil {
			return nil, fmt.Errorf("task not found: %d", tid)
		}
		timeoutSec := taskWaitDefaultSec
		if sec, perr := strconv.Atoi(params["timeout_sec"]); perr == nil && sec > 0 && sec <= taskWaitMaxSec {
			timeoutSec = sec
		}
		// 事件驱动等待任务进入终态（completed/failed/timeout）：不再 sleep 轮询。
		res := s.awaitTaskSettled(t, timeoutSec)
		if res.Gone {
			return nil, fmt.Errorf("task not found: %d", tid)
		}
		if res.SessionOffline != "" {
			return nil, fmt.Errorf("session %s offline (任务 #%d 未完成): 会话已断开", res.SessionOffline, tid)
		}
		cur := res.Task
		if res.Timeout {
			return map[string]interface{}{
				"task_id": cur.ID, "task_type": cur.TaskType, "command": cur.Command,
				"session_id": cur.SessionID, "status": cur.Status,
				"output": taskOutput(cur), "output_bytes": len(cur.Output), "error": cur.Error,
				"exit_code": cur.ExitCode, "timeout": true,
				"message": "等待超时，任务仍在执行",
			}, nil
		}
		return map[string]interface{}{
			"task_id": cur.ID, "task_type": cur.TaskType, "command": cur.Command,
			"session_id": cur.SessionID, "status": cur.Status,
			"output": taskOutput(cur), "output_bytes": len(cur.Output), "error": cur.Error,
			"exit_code": cur.ExitCode, "completed_at": cur.CompletedAt,
		}, nil
	// 任务类工具的**唯一出口**：创建内部任务 → 下发 → 事件驱动等待终态。
	// 具体超时与创建参数见 tool_tasks.go 的超时表（单一来源）。
	case "file_list", "file_download", "process_list", "process_kill",
		"screenshot", "credentials", "fileless_exec",
		"exec", "run_command", "user_info", "system_info", "service_list",
		"check_av", "net_info", "net_connections", "env_vars", "scheduled_tasks":
		return s.invokeTaskToolSync(name, params)
	case "session_kill":
		sid := params["session_id"]
		if sid == "" {
			return nil, fmt.Errorf("session_id required")
		}
		task, err := s.taskMgr.CreateExit(sid)
		if err != nil {
			return nil, err
		}
		if err := s.listener.PushTask(sid, task); err != nil {
			logging.Warn("api", "MCP session_kill push failed: %v", err)
		}
		return map[string]interface{}{"task_id": task.ID, "status": "kill sent"}, nil
	case "delegate":
		// 子代理：在指定会话执行剧本（并行能力），协调者可分发多会话。
		// 参数：playbook_id + session_id（单）或 session_ids（逗号分隔多会话并行）
		pb := params["playbook_id"]
		if pb == "" {
			return nil, fmt.Errorf("playbook_id required")
		}
		if s.playbookR == nil {
			return nil, fmt.Errorf("playbook runner not available")
		}
		sid := params["session_id"]
		many := params["session_ids"]
		if many != "" {
			ids := strings.Split(many, ",")
			runs := s.playbookR.RunParallel(ids, pb, 3)
			runIDs := make([]string, 0, len(runs))
			for _, run := range runs {
				runIDs = append(runIDs, run.ID)
			}
			return map[string]interface{}{
				"status": "delegated", "parallel": true,
				"playbook": pb, "run_ids": runIDs, "count": len(runIDs),
			}, nil
		}
		if sid == "" {
			return nil, fmt.Errorf("session_id or session_ids required")
		}
		run, err := s.playbookR.Run(pb, sid)
		if err != nil {
			return nil, err
		}
		return map[string]interface{}{
			"status": "delegated", "run_id": run.ID, "playbook": pb, "session_id": sid,
		}, nil
	case "playbook_status":
		// 查询剧本运行进度：参数 run_id
		rid := params["run_id"]
		if rid == "" {
			return nil, fmt.Errorf("run_id required")
		}
		if s.playbookR == nil {
			return nil, fmt.Errorf("playbook runner not available")
		}
		if run := s.playbookR.GetRun(rid); run != nil {
			return run, nil
		}
		return nil, fmt.Errorf("run not found: %s", rid)
	case "attack_suggest":
		sid := params["session_id"]
		sess, err := s.sessionMgr.Get(sid)
		if err != nil || sess == nil || sess.Info == nil {
			return nil, fmt.Errorf("session not found: %s", sid)
		}
		osName := strings.ToLower(sess.Info.OS)
		suggestions := []map[string]string{}
		if strings.Contains(osName, "windows") {
			suggestions = append(suggestions,
				map[string]string{"action": "av_detect", "desc": "检测目标杀软，评估免杀需求"},
				map[string]string{"action": "process_list", "desc": "枚举进程，识别 EDR/分析工具"},
				map[string]string{"action": "credentials", "desc": "尝试收集凭据（需提权后更有效）"},
				map[string]string{"action": "privesc_uac", "desc": "UAC 提权（普通权限会话）"},
			)
		} else {
			suggestions = append(suggestions,
				map[string]string{"action": "process_list", "desc": "枚举进程了解目标环境"},
				map[string]string{"action": "file_list", "desc": "查看敏感目录（/etc/shadow /root）"},
				map[string]string{"action": "sysinfo", "desc": "系统信息收集"},
			)
		}
		return map[string]interface{}{
			"session_id": sid, "os": sess.Info.OS, "suggestions": suggestions,
		}, nil
	case "result_read":
		// 结果回读元工具（v1.4.0 S2，LevelRead 免审批）：超长工具结果被外置后，
		// 模型按句柄分页取回内容。没有它，"外置"就等于把结果丢了。
		return s.readResult(params)
	case "plugin_list":
		mgr := plugin.GetManager()
		if mgr == nil {
			return nil, fmt.Errorf("Plugin manager not initialized")
		}
		return map[string]interface{}{"plugins": mgr.List(), "count": len(mgr.List())}, nil
	case "plugin_load":
		sid := params["session_id"]
		pid := params["plugin_id"]
		if sid == "" || pid == "" {
			return nil, fmt.Errorf("session_id and plugin_id required")
		}
		return s.loadPluginAwait(sid, pid, params["args"], 180)
	case "tunnel_start":
		sid := params["session_id"]
		if sid == "" {
			return nil, fmt.Errorf("session_id required")
		}
		port, _ := strconv.Atoi(params["local_port"])
		// 代理认证可选：auth_user/auth_pass 留空 = 无认证（兼容旧调用）。
		auth := &tunnel.AuthConfig{Username: params["auth_user"], Password: params["auth_pass"]}
		if err := auth.Validate(); err != nil {
			return nil, err
		}
		// v1.4.1：创建即落库（与 HTTP POST /tunnels 同一入口），重启后自动恢复。
		p, err := s.startTunnelPersisted(sid, port, auth, params["remark"])
		if err != nil {
			return nil, err
		}
		return map[string]interface{}{
			"session_id": sid, "local_port": p, "status": "running", "auth_enabled": auth.Enabled(),
		}, nil
	case "tunnel_list":
		s.socks5Mu.RLock()
		slist := []map[string]interface{}{}
		for sid, socks5 := range s.socks5Servers {
			slist = append(slist, map[string]interface{}{
				"session_id":   sid,
				"local_port":   socks5.GetPort(),
				"tunnels":      len(socks5.GetTunnelManager().ListTunnels()),
				"auth_enabled": socks5.AuthEnabled(),
			})
		}
		s.socks5Mu.RUnlock()
		return map[string]interface{}{"servers": slist, "count": len(slist)}, nil
	case "tunnel_stop":
		sid := params["session_id"]
		if sid == "" {
			return nil, fmt.Errorf("session_id required")
		}
		// v1.4.1：停代理的同时删库——否则下次重启会把操作员主动停掉的代理又恢复出来。
		if err := s.closeTunnel(sid); err != nil {
			return nil, err
		}
		return map[string]interface{}{"session_id": sid, "status": "stopped"}, nil
	case "web_search":
		return webSearch(params["query"])
	case "remote_download":
		return remoteToolDownload(params["url"])
	case "tool_download_status":
		return toolDownloadStatus(params["dl_id"])
	case "tool_list":
		return listServerTools(), nil
	case "plugin_upload":
		src := params["source"]
		if src == "" {
			return nil, fmt.Errorf("source (file in data/tools) required")
		}
		name := params["name"]
		if name == "" {
			// 默认用 source 的纯文件名（source 允许是 data/tools 下的相对子路径）。
			name = filepath.Base(src)
		}
		// 先校验 name、再解析/读取 source：非法名字直接 4xx，绝不先落盘再报错。
		// 这里与 Manager.Add 用同一个校验函数（Add 内部还会再校验一次，纵深防御）。
		if verr := plugin.ValidatePluginName(name); verr != nil {
			return nil, verr
		}
		toolPath, terr := resolveToolPath(src)
		if terr != nil {
			return nil, terr
		}
		data, rerr := os.ReadFile(toolPath)
		if rerr != nil {
			return nil, fmt.Errorf("read tool failed: %w", rerr)
		}
		mgr := plugin.GetManager()
		if mgr == nil {
			return nil, fmt.Errorf("插件管理器未初始化")
		}
		p, perr := mgr.Add(name, data, params["description"])
		if perr != nil {
			return nil, perr
		}
		return map[string]interface{}{
			"id": p.ID, "name": p.Name, "type": p.Type, "size": len(data),
			"message": "已上传到插件库，可用 plugin_load 加载到会话执行",
		}, nil
	case "payload_build":
		return s.toolBuildPayload(params)
	case "reachability_diag":
		return s.toolReachabilityDiag(params)
	case "sessions_bulk_command":
		return s.toolSessionsBulkCommand(params)
	case "task_history":
		return s.toolTaskHistory(params)
	default:
		return nil, fmt.Errorf("unknown tool: %s", name)
	}
}

// webSearch 联网搜索（DuckDuckGo Instant Answer；服务端侧请求，供 AI 情报/工具检索）。
func webSearch(q string) (interface{}, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return nil, fmt.Errorf("query required")
	}
	uq := url.QueryEscape(q)
	client := &http.Client{Timeout: 25 * time.Second}
	resp, err := client.Get("https://api.duckduckgo.com/?q=" + uq + "&format=json&no_html=1&skip_disambig=1")
	if err != nil {
		return nil, fmt.Errorf("web search failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	var m map[string]interface{}
	json.Unmarshal(body, &m)

	items := []map[string]string{}
	if abs, ok := m["AbstractText"].(string); ok && abs != "" {
		u, _ := m["AbstractURL"].(string)
		items = append(items, map[string]string{"title": "摘要", "snippet": truncateStr(abs, 600), "url": u})
	}
	if rel, ok := m["RelatedTopics"].([]interface{}); ok {
		for _, r := range rel {
			rm, ok := r.(map[string]interface{})
			if !ok {
				continue
			}
			if text, ok := rm["Text"].(string); ok && text != "" {
				items = append(items, map[string]string{"title": "相关", "snippet": truncateStr(text, 300)})
			}
			if len(items) >= 20 {
				break
			}
		}
	}
	return map[string]interface{}{"query": q, "results": items, "count": len(items)}, nil
}

// ─── 异步工具下载 ───────────────────────────────────────────────────
// 下载到服务端 data/tools/ 不再阻塞 ReAct 循环：remote_tool_download 立即
// 返回 dl_id，后台 goroutine 拉取，前端/Agent 用 tool_download_status 轮询。
// 内置内网/回环 IP 拒绝（SSRF 防护）与可选域名白名单。

var (
	downloadsMu sync.Mutex
	downloads   = map[string]*downloadJob{}
)

type downloadJob struct {
	ID     string `json:"id"`
	URL    string `json:"url"`
	Status string `json:"status"` // running / done / failed
	Name   string `json:"name,omitempty"`
	Path   string `json:"path,omitempty"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	Error  string `json:"error,omitempty"`
}

// downloadAllowed 校验下载目标：仅 http(s)，且拒绝内网/回环/保留地址（SSRF 防护）。
// allowlist 非空时仅允许在列表内的主机名。
func downloadAllowed(rawURL string, allowlist []string) error {
	if !strings.HasPrefix(rawURL, "http://") && !strings.HasPrefix(rawURL, "https://") {
		return fmt.Errorf("url must be http(s)://")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("invalid url")
	}

	// 域名白名单（若有）
	if len(allowlist) > 0 {
		ok := false
		for _, h := range allowlist {
			if strings.EqualFold(h, u.Hostname()) || strings.HasSuffix(strings.ToLower(u.Hostname()), "."+strings.ToLower(h)) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("host %s not in download allowlist", u.Hostname())
		}
	}

	// 解析并拒绝内网/回环/保留地址（SSRF）
	ips, err := net.LookupIP(u.Hostname())
	if err != nil {
		return fmt.Errorf("resolve failed: %w", err)
	}
	for _, ip := range ips {
		if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
			return fmt.Errorf("refusing to download from non-public address: %s", ip.String())
		}
	}
	return nil
}

// remoteToolDownload 启动异步下载：立即返回 dl_id，下载在后台进行。
func remoteToolDownload(rawURL string) (map[string]interface{}, error) {
	cfg := config.Get()
	var allowlist []string
	if cfg != nil {
		allowlist = cfg.AI.DownloadAllowlist
	}
	if err := downloadAllowed(rawURL, allowlist); err != nil {
		return nil, err
	}

	job := &downloadJob{ID: newDownloadID(), URL: rawURL, Status: "running"}
	downloadsMu.Lock()
	downloads[job.ID] = job
	downloadsMu.Unlock()

	go func() {
		client := &http.Client{Timeout: 120 * time.Second}
		resp, err := client.Get(rawURL)
		if err != nil {
			job.fail("download failed: " + err.Error())
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			job.fail(fmt.Sprintf("download status %d", resp.StatusCode))
			return
		}
		limited := io.LimitReader(resp.Body, 256<<20)

		name := pathBase(filepath.Base(uPath(rawURL)))
		if name == "" || name == "." || name == "/" {
			name = fmt.Sprintf("tool-%d", time.Now().Unix())
		}
		dir := filepath.Join("data", "tools")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			job.fail(err.Error())
			return
		}
		dst := filepath.Join(dir, name)
		f, err := os.Create(dst)
		if err != nil {
			job.fail(err.Error())
			return
		}
		n, err := io.Copy(f, limited)
		f.Close()
		if err != nil {
			os.Remove(dst)
			job.fail("save failed: " + err.Error())
			return
		}
		h := sha256.Sum256(mustReadFile(dst))
		job.Name = name
		job.Path = dst
		job.Size = n
		job.SHA256 = hex.EncodeToString(h[:])
		job.Status = "done"
		// 更新工具索引
		reindexTools()
	}()

	return map[string]interface{}{
		"dl_id":   job.ID,
		"status":  "running",
		"message": "已在后台下载，用 tool_download_status(dl_id) 查询进度；完成后用 tool_list 查看。",
	}, nil
}

// toolDownloadStatus 查询一次异步下载的状态。
func toolDownloadStatus(dlID string) (interface{}, error) {
	downloadsMu.Lock()
	job, ok := downloads[dlID]
	downloadsMu.Unlock()
	if !ok {
		return nil, fmt.Errorf("download not found: %s", dlID)
	}
	return job, nil
}

func (j *downloadJob) fail(msg string) {
	downloadsMu.Lock()
	j.Status = "failed"
	j.Error = msg
	downloadsMu.Unlock()
}

func newDownloadID() string {
	return fmt.Sprintf("dl-%d-%d", time.Now().UnixNano(), atomic.AddUint64(&downloadSeq, 1))
}

var downloadSeq uint64

// reindexTools 重建 data/tools/index.json（元数据索引：名称/大小/hash/平台/架构/用途）。
func reindexTools() {
	dir := filepath.Join("data", "tools")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	idx := []map[string]interface{}{}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name())
		info, _ := e.Info()
		sum := sha256.Sum256(mustReadFile(p))
		idx = append(idx, map[string]interface{}{
			"name": e.Name(), "size": info.Size(), "path": p,
			"sha256": hex.EncodeToString(sum[:]),
			"kind":   guessToolKind(e.Name()), "platform": guessToolPlatform(e.Name()),
			"arch": guessToolArch(e.Name()), "usage": guessToolUsage(e.Name()),
		})
	}
	if b, err := json.Marshal(map[string]interface{}{"tools": idx, "count": len(idx)}); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "index.json"), b, 0o644)
	}
}

func uPath(s string) string {
	if u, err := url.Parse(s); err == nil {
		return u.Path
	}
	return s
}

func pathBase(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func mustReadFile(p string) []byte {
	b, _ := os.ReadFile(p)
	return b
}

// listServerTools 列出服务端 data/tools/ 已下载的可复用工具，附带用途/平台/校验（供 AI 精准决策）。
func listServerTools() interface{} {
	dir := filepath.Join("data", "tools")
	items := []map[string]interface{}{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return map[string]interface{}{"dir": dir, "tools": items, "count": 0}
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name())
		info, _ := e.Info()
		sum := sha256.Sum256(mustReadFile(p))
		items = append(items, map[string]interface{}{
			"name":     e.Name(),
			"size":     info.Size(),
			"path":     p,
			"sha256":   hex.EncodeToString(sum[:]),
			"kind":     guessToolKind(e.Name()),     // bof/shellcode/dll/exe
			"platform": guessToolPlatform(e.Name()), // windows / linux / macos / 通用
			"arch":     guessToolArch(e.Name()),     // amd64 / 386 / arm64 / 通用
			"usage":    guessToolUsage(e.Name()),    // 用途（凭据收集/载荷/插件等）
		})
	}
	return map[string]interface{}{"dir": dir, "tools": items, "count": len(items)}
}

// guessToolPlatform 按扩展名/名字推断目标平台。
func guessToolPlatform(name string) string {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".exe", ".dll", ".o", ".obj", ".sys", ".bof":
		return "windows"
	case ".elf", ".so":
		return "linux"
	case ".macho", ".dylib":
		return "macos"
	case ".bin", ".raw":
		return "shellcode(通用)"
	default:
		return "通用"
	}
}

// guessToolArch 按文件名字面推断架构（x64/64→amd64，x86/32→386，arm→arm64）。
func guessToolArch(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "arm64"), strings.Contains(n, "aarch64"):
		return "arm64"
	case strings.Contains(n, "arm"):
		return "arm"
	case strings.Contains(n, "x64"), strings.Contains(n, "-64"), strings.Contains(n, "64bit"):
		return "amd64"
	case strings.Contains(n, "x86"), strings.Contains(n, "-32"), strings.Contains(n, "32bit"):
		return "386"
	default:
		return "通用"
	}
}

// guessToolUsage 按文件名/扩展名推断用途（供 AI 决策插件 vs 内存加载）。
func guessToolUsage(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "mimikatz"), strings.Contains(n, "sekurlsa"):
		return "凭据收集"
	case strings.Contains(n, "procdump"), strings.Contains(n, "dumpert"):
		return "进程内存转储"
	case strings.Contains(n, "winpeas"), strings.Contains(n, "linpeas"):
		return "特权提升检查"
	case strings.Contains(n, "seatbelt"), strings.Contains(n, "sharp"):
		return "主机枚举"
	case strings.Contains(n, "kekeo"), strings.Contains(n, "rubeus"):
		return "Kerberos 票据"
	case strings.Contains(n, "psexec"), strings.Contains(n, "wmiexec"):
		return "横向执行"
	case strings.Contains(n, "beacon"), strings.Contains(n, "shellcode"), strings.Contains(n, "loader"):
		return "载荷/内存加载"
	case strings.Contains(n, "keylogger"), strings.Contains(n, "clip"):
		return "键盘记录"
	case strings.Contains(n, "edr"), strings.Contains(n, "bypass"), strings.Contains(n, "av"):
		return "绕杀软/EDR"
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".dll":
		return "DLL(插件/反射加载)"
	case ".exe":
		return "可执行工具"
	case ".bin", ".raw":
		return "shellcode(内存加载)"
	case ".o", ".obj":
		return "BOF 插件"
	case ".so":
		return "Linux 共享库"
	}
	return "通用工具"
}

// guessToolKind 按扩展名推测内存加载类型（供 fileless_exec 缺省 kind）。
// resolveToolPath 把"工具名"解析成 `data/tools` 下的安全绝对路径。
//
// ⚠️ `src` 来自 LLM/外部 MCP 客户端，属**不可信输入**。旧实现直接
// `filepath.Join("data", "tools", src)` 再 `os.ReadFile`，于是 `src = "../../../<任意文件>"`
// 就能读到工作目录外的文件（`plugin_upload`/`fileless_exec` 还会把它入库或送去执行）——
// 这是一条完整的**路径穿越 → 任意文件读取/执行**链。这里做四道校验：
//  1. 非空、非绝对路径（Unix `/` 与 Windows `\`、盘符 `C:` 都拒）；
//  2. `filepath.Clean` 后不得为 `.`/`..`/以 `..` 开头；
//  3. 拼接后 `Abs`/`Rel` 结果必须仍在 `data/tools` 内（防编码/分隔符花招）；
//  4. 物理断言（复审计 N1，fail-closed）：委托 resolveInDir —— 父目录与已存在的
//     目标必须能被 `EvalSymlinks` 解析（**报错即拒绝**，绝不回落词法），并对真实
//     路径重做 Rel 断言；同时逐段 `Lstat` 拒绝 junction/mount point
//     （junction 在 Lstat 下不是 symlink，只能靠 ModeIrregular 识别）。
//     旧实现把「EvalSymlinks 报错」当作「不存在」放行，于是 data/tools 下一个
//     指向 %WINDIR% 的 junction 就能让 plugin_upload 读到 win.ini。
func resolveToolPath(src string) (string, error) {
	name := strings.TrimSpace(src)
	if name == "" {
		return "", fmt.Errorf("source (file in data/tools) required")
	}
	if filepath.IsAbs(name) || strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\`) {
		return "", fmt.Errorf("source must be a relative path under data/tools")
	}
	if len(name) >= 2 && name[1] == ':' {
		return "", fmt.Errorf("source must be a relative path under data/tools")
	}
	clean := filepath.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("source escapes data/tools")
	}
	base, err := filepath.Abs(filepath.Join("data", "tools"))
	if err != nil {
		return "", fmt.Errorf("resolve data/tools: %w", err)
	}
	full, err := filepath.Abs(filepath.Join(base, clean))
	if err != nil {
		return "", fmt.Errorf("resolve source: %w", err)
	}
	sep := string(os.PathSeparator)
	if full != base && !strings.HasPrefix(full, base+sep) {
		return "", fmt.Errorf("source escapes data/tools")
	}
	// 唯一物理校验入口：与载荷路径共用同一套 fail-closed 实现，避免两处逻辑漂移。
	resolved, err := resolveInDir(base, clean)
	if err != nil {
		return "", fmt.Errorf("source escapes data/tools: %w", err)
	}
	return resolved, nil
}

func guessToolKind(src string) string {
	ext := strings.ToLower(filepath.Ext(src))
	switch ext {
	case ".o", ".obj", ".bof":
		return "bof"
	case ".dll":
		return "dll"
	case ".exe":
		return "exe"
	default:
		return "shellcode" // .bin/.raw/无后缀按 shellcode
	}
}

// builtinCommand 高层命令工具 → 预制命令字符串。
func builtinCommand(name, raw string) string {
	switch name {
	case "run_command":
		return raw
	case "user_info":
		return "whoami && whoami /priv && net user"
	case "system_info":
		return "systeminfo"
	case "service_list":
		return "sc queryex type= service state= all"
	case "check_av":
		return "tasklist /v /fo csv"
	case "net_info":
		return "ipconfig /all"
	case "net_connections":
		return "netstat -ano"
	case "env_vars":
		return "set"
	case "scheduled_tasks":
		return "schtasks /query /fo csv /v"
	default:
		return raw
	}
}

// mcpPushResult 创建任务后推送，返回标准响应（task_id 供 agent 用 task_wait 取结果）。
// 推送失败不致命：任务已入队，心跳轮询/重连补发会派发。
// 仅保留给仍需要异步编排的调用方（如 task_submit / 外部 MCP 客户端）。
func (s *Server) mcpPushResult(sid string, taskInfo *types.TaskInfo) map[string]interface{} {
	if s.listener != nil {
		if err := s.listener.PushTask(sid, taskInfo); err != nil {
			logging.Warn("api", "MCP task push to %s failed: %v", sid, err)
		}
	}
	return map[string]interface{}{
		"task_id":   taskInfo.ID,
		"task_type": taskInfo.TaskType,
		"status":    "pushed",
		"hint":      "用 task_wait 工具等待任务完成并获取结果",
	}
}

// pushAndAwait 对「已创建」的任务立即推送并原子等待终态（同 task_wait 语义）。
// 返回最终结果 map（含 output/status/exit_code），供各类一次性工具原子化：
// agent 一次调用即拿结果，无需再拼 task_id / 调 task_wait，杜绝编造 task_id。
//
// v1.4.0 S2：等待改为**事件驱动**（任务终结通知 + 一次性 deadline 定时器 +
// 会话判活翻转点，见 task_await.go）。返回结构与超时语义与改造前逐字一致；
// 变的只是"怎么等到结果"，不再有 500ms 轮询。
func (s *Server) pushAndAwait(sid string, taskInfo *types.TaskInfo, timeoutSec int) (map[string]interface{}, error) {
	if taskInfo == nil {
		return nil, fmt.Errorf("empty task")
	}
	timeoutSec = clampToolWait(timeoutSec)
	// 会话必须存在且活跃，否则直接失败（不等轮询）
	if st, serr := s.sessionMgr.GetStatus(sid); serr != nil || st != "active" {
		return nil, fmt.Errorf("session %s not active (offline): 无法下发任务", sid)
	}
	if s.listener != nil {
		if err := s.listener.PushTask(sid, taskInfo); err != nil {
			logging.Warn("api", "pushAndAwait push to %s failed: %v", sid, err)
		}
	}
	res := s.awaitTaskSettled(taskInfo, timeoutSec)
	switch {
	case res.Gone:
		return nil, fmt.Errorf("task %d vanished", taskInfo.ID)
	case res.SessionOffline != "":
		// 会话离线：立即失败，不等满超时（既有熔断语义）
		return nil, fmt.Errorf("session %s went offline while task #%d running", res.SessionOffline, taskInfo.ID)
	case res.Timeout:
		// 超时：返回当前状态 + timeout 标记
		return taskTimeoutResult(sid, res.Task), nil
	default:
		return taskEnvelopeByStatus(sid, res.Task), nil
	}
}

// taskOutput 返回任务输出的**展示文本**（唯一转换点，见 output_display.go）：
// 原始 Output 若是 GBK 控制台字节，这里按 CP936 解码成 UTF-8；合法 UTF-8 原样返回。
// 转换只作用于返回值，task.Output 与数据库里的原始字节不变（raw=1 可无损回读）。
//
// ⚠️ 这里**故意不再做字符串截断**（历史实现是 truncateStr(t.Output, 8000/4000)）。
// 工具层一旦把 JSON 正文切成两半，下游再也无法恢复：
//   - 截图结果是 `{"image":"<base64>","format":"png"}`，切在中间 = base64 非法、JSON 非法，
//     模型/前端拿到的是"坏数据"而不是"部分数据"；
//   - 而且它把"该不该外置、截断到多少"这个决策从**上下文层**（按内联上限 + 句柄回读）
//     下移到了工具层（一个写死的 8000），两处口径必然打架。
//
// 正确分工：工具层返回**真实完整结果**，由 mcp.InlineForModel（内置 Agent）或
// mcp.Envelope.FinalizeInline（对外 MCP）决定"内联还是外置成句柄"，并且一旦截断
// 必定带显式标注。output_bytes 供调用方判断到底拿了多少。
func taskOutput(t *types.TaskInfo) string {
	if t == nil {
		return ""
	}
	return displayOutput(t.Output)
}

// execAndAwait TaskOrchestrator 核心：在指定会话下发一次性命令并原子等待结果。
// 服务端统一完成 创建→推送→等待→归位，返回最终输出/退出码。
// Agent 只需调用一次（无需自己拼 task_id / task_wait，杜绝编造 task_id 与乱序）。
// 熔断语义：会话离线立即返回明确错误；任务超时返回 timeout 标记。
//
// v1.4.0 S2：创建与等待都收敛到 tool_tasks.go 的同一份映射（超时表 + planToolTask），
// 这里只保留"更早的会话熔断"这一步——它必须发生在创建任务**之前**，否则离线时
// 会先凭空落一条任务记录（既有行为，语义不动）。
func (s *Server) execAndAwait(sid, cmd string, timeoutSec int) (map[string]interface{}, error) {
	if sid == "" || cmd == "" {
		return nil, fmt.Errorf("session_id and command required")
	}
	// 会话必须存在且活跃，否则直接失败（不等轮询）
	if st, serr := s.sessionMgr.GetStatus(sid); serr != nil || st != "active" {
		return nil, fmt.Errorf("session %s not active (offline): 无法下发命令", sid)
	}
	params := map[string]string{
		"session_id":  sid,
		"command":     cmd,
		"timeout_sec": strconv.Itoa(timeoutSec),
	}
	return s.invokeTaskToolSync("exec", params)
}
