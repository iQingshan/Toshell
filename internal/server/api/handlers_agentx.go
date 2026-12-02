package api

// C2-Agent（v1.5.0 大更新 / SOLUTION B 轨 M1）：目标 → 意图 → 执行 → 事实/证据 → 报告。
//
// 与现有 Copilot（ReAct 循环）的分工：
//   - Copilot：人在环中的对话式协作，每步需要人看着；
//   - AgentX：一次下达一个**目标**，自己拆成意图并顺序执行，过程与产物全部落库。
//
// M1 的安全边界：**只自动执行只读工具**（LevelRead）。会影响目标的工具
// （confirm/danger，如下发命令、构建载荷）不会被 AgentX 自动执行：它会被标成 skipped 并写明原因，
// 需要人到 Copilot/界面里带审批地执行。这是“全能”与“不会自己跑飞”的平衡点。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"
	"toshell/internal/server/ai"
	"toshell/internal/server/database"
	"toshell/internal/server/logging"
	"toshell/internal/server/mcp"
)

// agentxAllowedTools M1 允许自动执行的工具（均为只读）。
// 新增工具时必须同时在这里与注册表里登记，否则 AgentX 不会执行它。
var agentxAllowedTools = map[string]bool{
	"session_list":        true,
	"session_context":     true,
	"process_list":        true,
	"file_list":           true,
	"system_info":         true,
	"user_info":           true,
	"service_list":        true,
	"net_info":            true,
	"net_connections":     true,
	"env_vars":            true,
	"scheduled_tasks":     true,
	"check_av":            true,
	"tunnel_list":         true,
	"task_history":        true,
	"reachability_diag":   true,
	"intel_query":         true,
}

// agentxRunning 防止同一 goal 被并发跑两个 worker。
var agentxRunning sync.Map

// ---- 请求/响应 ----

type agentxStartReq struct {
	Objective string `json:"objective"`
	MaxSteps  int    `json:"max_steps"`
}

// startAgentXGoalHandler POST /api/v1/agentx/goals
func (s *Server) startAgentXGoalHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	db := database.Get()
	if db == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "当前部署没有数据库，C2-Agent 需要落库才能跟踪目标/意图")
		return
	}
	var req agentxStartReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	objective := strings.TrimSpace(req.Objective)
	if objective == "" {
		writeJSONError(w, http.StatusBadRequest, "objective 必填")
		return
	}
	if len(objective) > 2000 {
		objective = objective[:2000]
	}
	if req.MaxSteps <= 0 || req.MaxSteps > 8 {
		req.MaxSteps = 5
	}

	now := time.Now().Unix()
	goal := &database.AgentXGoal{
		ID:        fmt.Sprintf("goal-%d", time.Now().UnixNano()),
		Objective: objective,
		Status:    "running",
		CreatedAt: now, UpdatedAt: now,
	}
	if err := db.CreateAgentXGoal(goal); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	intents := s.planAgentXIntents(objective, req.MaxSteps)
	if err := db.AddAgentXIntents(goal.ID, intents); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	go s.runAgentXGoal(goal.ID)

	json.NewEncoder(w).Encode(map[string]interface{}{
		"goal_id": goal.ID, "status": "running", "intents": len(intents),
	})
}

// planAgentXIntents 优先用 LLM 拆解；LLM 不可用/输出不合法时用确定性拆解。
func (s *Server) planAgentXIntents(objective string, maxSteps int) []*database.AgentXIntent {
	if s.copilot != nil && s.copilot.Enabled() {
		if list := s.planAgentXWithLLM(objective, maxSteps); len(list) > 0 {
			return list
		}
	}
	// 确定性兑底：先看有哪些会话，再回查历史，最后自检上线可达性。
	list := []*database.AgentXIntent{
		{Title: "枚举当前在线会话", Tool: "session_list", ParamsJSON: "{}", Why: "先确认目标在不在线"},
		{Title: "回查近期任务", Tool: "task_history", ParamsJSON: `{"limit":"10"}`, Why: "取近期回执作证据"},
		{Title: "上线可达性自检", Tool: "reachability_diag", ParamsJSON: "{}", Why: "排除配置问题"},
	}
	// 目标里提到“载荷/payload”时追加一条**需要人工审批**的构建意图：
	// 默认会被标 skipped，操作员在 AgentX 页面点“批准”才会真编译（M2 审批回路）。
	lower := strings.ToLower(objective)
	if strings.Contains(objective, "载荷") || strings.Contains(lower, "payload") {
		osName, arch := "windows", "amd64"
		if strings.Contains(lower, "linux") {
			osName = "linux"
		}
		if strings.Contains(lower, "386") {
			arch = "386"
		}
		params, _ := json.Marshal(map[string]string{"os": osName, "arch": arch, "profile": "light", "format": "exe"})
		list = append(list, &database.AgentXIntent{
			Title: "构建 " + osName + "/" + arch + " 载荷（需批准）", Tool: "payload_build",
			ParamsJSON: string(params), Why: "目标里要求出载荷",
		})
	}
	return list
}

type agentxPlanItem struct {
	Title  string            `json:"title"`
	Tool   string            `json:"tool"`
	Params map[string]string `json:"params"`
	Why    string            `json:"why"`
}

func (s *Server) planAgentXWithLLM(objective string, maxSteps int) []*database.AgentXIntent {
	tools := make([]string, 0, len(agentxAllowedTools))
	for name := range agentxAllowedTools {
		tools = append(tools, name)
	}
	sys := "你是 C2 副驾驶的计划器。把用户目标拆成不超过 " + fmt.Sprint(maxSteps) +
		" 步的**只读**意图。只能用这些工具：" + strings.Join(tools, ", ") +
		"。只输出 JSON 数组，元素：{\"title\":\"中文短句\",\"tool\":\"工具名\",\"params\":{...},\"why\":\"为何需要\"}。不要输出任何其它文字。"
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	reply, _, err := s.copilot.Chat(ctx, []ai.Message{
		{Role: "system", Content: sys},
		{Role: "user", Content: objective},
	})
	if err != nil {
		logging.Warn("agentx", "计划器 LLM 失败，回退确定性拆解：%v", err)
		return nil
	}
	start := strings.Index(reply, "[")
	end := strings.LastIndex(reply, "]")
	if start < 0 || end <= start {
		return nil
	}
	var items []agentxPlanItem
	if err := json.Unmarshal([]byte(reply[start:end+1]), &items); err != nil {
		return nil
	}
	out := make([]*database.AgentXIntent, 0, len(items))
	for _, it := range items {
		tool := strings.TrimSpace(it.Tool)
		if !agentxAllowedTools[tool] {
			continue
		}
		params, _ := json.Marshal(it.Params)
		title := strings.TrimSpace(it.Title)
		if title == "" {
			title = tool
		}
		out = append(out, &database.AgentXIntent{Title: title, Tool: tool, ParamsJSON: string(params), Why: it.Why})
		if len(out) >= maxSteps {
			break
		}
	}
	return out
}

// runAgentXGoal 串行执行意图直到没有 pending。
func (s *Server) runAgentXGoal(goalID string) {
	if _, loaded := agentxRunning.LoadOrStore(goalID, true); loaded {
		return
	}
	defer agentxRunning.Delete(goalID)

	db := database.Get()
	if db == nil {
		return
	}
	failures := 0
	for {
		it, err := db.NextPendingAgentXIntent(goalID)
		if err != nil {
			// 没有 pending：结束
			reason := ""
			if failures > 0 {
				reason = fmt.Sprintf("%d 个意图失败", failures)
			}
			db.UpdateAgentXGoalStatus(goalID, "done", reason, time.Now().Unix())
			return
		}
		// 已取消？
		if g, gerr := db.GetAgentXGoal(goalID); gerr == nil && g.Status == "cancelled" {
			return
		}

		started := time.Now().Unix()
		var params map[string]string
		if it.ParamsJSON != "" {
			_ = json.Unmarshal([]byte(it.ParamsJSON), &params)
		}

		// LevelRead 之外的工具：不自动执行，标 skipped 并说明；
		// 但如果操作员已通过 /approve 人工批准（override=1），就按批准执行（M2 审批回路）。
		override, _ := db.IntentOverride(it.ID)
		if !override {
			if lv := mcp.Default().LevelOf(it.Tool); lv != mcp.LevelRead || !agentxAllowedTools[it.Tool] {
				msg := "该意图需要人审批（工具 " + it.Tool + " 不属只读白名单），AgentX 不自动执行"
				_ = db.FinishAgentXIntent(it.ID, "skipped", msg, "", started, time.Now().Unix())
				continue
			}
		}

		res, callErr := s.invokeTool(it.Tool, params)
		if callErr != nil {
			failures++
			_ = db.FinishAgentXIntent(it.ID, "failed", "", callErr.Error(), started, time.Now().Unix())
			continue
		}
		blob, _ := json.Marshal(res)
		summary := string(blob)
		if len(summary) > 2000 {
			summary = summary[:2000] + `…(已截断)`
		}
		sum := sha256.Sum256(blob)
		_ = db.FinishAgentXIntent(it.ID, "done", summary, "", started, time.Now().Unix())
		_ = db.AddAgentXEvidence(&database.AgentXEvidence{
			GoalID: goalID, IntentID: it.ID, Source: it.Tool,
			SHA256: hex.EncodeToString(sum[:]), Content: summary, CreatedAt: time.Now().Unix(),
		})
		_ = db.AddAgentXFact(&database.AgentXFact{
			GoalID: goalID, IntentID: it.ID, Kind: "observation",
			Content: it.Title + "：" + summarizeOutput(summary, 200), CreatedAt: time.Now().Unix(),
		})
	}
}

// listAgentXGoalsHandler GET /api/v1/agentx/goals
func (s *Server) listAgentXGoalsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	db := database.Get()
	if db == nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"goals": []interface{}{}})
		return
	}
	goals, err := db.ListAgentXGoals(30)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	json.NewEncoder(w).Encode(map[string]interface{}{"goals": goals, "count": len(goals)})
}

// getAgentXGoalHandler GET /api/v1/agentx/goals/{id}
func (s *Server) getAgentXGoalHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	db := database.Get()
	if db == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "无数据库")
		return
	}
	id := mux.Vars(r)["id"]
	goal, err := db.GetAgentXGoal(id)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "目标不存在")
		return
	}
	intents, _ := db.ListAgentXIntents(id)
	facts, _ := db.ListAgentXFacts(id)
	evidence, _ := db.ListAgentXEvidence(id)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"goal": goal, "intents": intents, "facts": facts, "evidence": evidence,
	})
}

// cancelAgentXGoalHandler POST /api/v1/agentx/goals/{id}/cancel
func (s *Server) cancelAgentXGoalHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	db := database.Get()
	if db == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "无数据库")
		return
	}
	id := mux.Vars(r)["id"]
	if err := db.UpdateAgentXGoalStatus(id, "cancelled", "操作员手动取消", time.Now().Unix()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	json.NewEncoder(w).Encode(map[string]interface{}{"goal_id": id, "status": "cancelled"})
}

// agentXReportHandler GET /api/v1/agentx/goals/{id}/report：把目标+意图+事实+证据汇成 markdown。
func (s *Server) agentXReportHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	db := database.Get()
	if db == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "无数据库")
		return
	}
	id := mux.Vars(r)["id"]
	goal, err := db.GetAgentXGoal(id)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "目标不存在")
		return
	}
	intents, _ := db.ListAgentXIntents(id)
	facts, _ := db.ListAgentXFacts(id)
	evidence, _ := db.ListAgentXEvidence(id)

	var b strings.Builder
	fmt.Fprintf(&b, "# C2-Agent 行动报告：%s\n\n", goal.Objective)
	fmt.Fprintf(&b, "- 目标 ID：`%s`\n- 状态：%s\n- 创建：%s\n", goal.ID, goal.Status, time.Unix(goal.CreatedAt, 0).Format(time.RFC3339))
	if goal.StopReason != "" {
		fmt.Fprintf(&b, "- 结束原因：%s\n", goal.StopReason)
	}
	b.WriteString("\n## 意图与执行\n\n| # | 意图 | 工具 | 状态 | 说明 |\n|---|---|---|---|---|\n")
	for _, it := range intents {
		note := it.ResultSummary
		if it.Error != "" {
			note = it.Error
		}
		note = strings.ReplaceAll(strings.ReplaceAll(note, "|", "\\|"), "\n", " ")
		if len(note) > 160 {
			note = note[:160] + "…"
		}
		fmt.Fprintf(&b, "| %d | %s | `%s` | %s | %s |\n", it.Seq, it.Title, it.Tool, it.Status, note)
	}
	b.WriteString("\n## 事实\n\n")
	for _, f := range facts {
		fmt.Fprintf(&b, "- %s\n", f.Content)
	}
	b.WriteString("\n## 证据（sha256）\n\n| 来源 | sha256 | 采集时间 |\n|---|---|---|\n")
	for _, e := range evidence {
		fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", e.Source, e.SHA256[:16], time.Unix(e.CreatedAt, 0).Format(time.RFC3339))
	}
	b.WriteString("\n> 本报告由 AgentX 自动生成；证据行的 sha256 对应每次工具调用的完整输出，可用 `GET /api/v1/agentx/goals/{id}` 回查原文。\n")

	json.NewEncoder(w).Encode(map[string]interface{}{"goal_id": id, "markdown": b.String()})
}

// approveAgentXIntentHandler POST /api/v1/agentx/goals/{id}/intents/{intentID}/approve
// body: {"allow": true|false}。allow=true -> 重置为 pending 并打 override，worker 继续跑；
// allow=false -> 标 skipped（人工拒绝）。这是 M2 的“人工审批回路”。
func (s *Server) approveAgentXIntentHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	db := database.Get()
	if db == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "无数据库")
		return
	}
	vars := mux.Vars(r)
	goalID := vars["id"]
	intentID := vars["intentID"]
	var req struct {
		Allow bool `json:"allow"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<10)).Decode(&req)

	var id int64
	if _, err := fmt.Sscanf(intentID, "%d", &id); err != nil || id <= 0 {
		writeJSONError(w, http.StatusBadRequest, "意图 ID 不合法")
		return
	}
	intents, err := db.ListAgentXIntents(goalID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	found := false
	for _, it := range intents {
		if it.ID == id {
			found = true
			break
		}
	}
	if !found {
		writeJSONError(w, http.StatusNotFound, "该目标下没有这条意图")
		return
	}

	if req.Allow {
		if err := db.ApproveAgentXIntent(id); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = db.UpdateAgentXGoalStatus(goalID, "running", "", time.Now().Unix())
		go s.runAgentXGoal(goalID)
		json.NewEncoder(w).Encode(map[string]interface{}{"intent_id": id, "status": "approved"})
		return
	}
	if err := db.FinishAgentXIntent(id, "skipped", "", "操作员人工拒绝", time.Now().Unix(), time.Now().Unix()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	json.NewEncoder(w).Encode(map[string]interface{}{"intent_id": id, "status": "rejected"})
}
