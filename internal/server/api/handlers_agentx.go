package api

// C2-Agent\uff08v1.5.0 \u5927\u66f4\u65b0 / SOLUTION B \u8f68 M1\uff09\uff1a\u76ee\u6807 \u2192 \u610f\u56fe \u2192 \u6267\u884c \u2192 \u4e8b\u5b9e/\u8bc1\u636e \u2192 \u62a5\u544a\u3002
//
// \u4e0e\u73b0\u6709 Copilot\uff08ReAct \u5faa\u73af\uff09\u7684\u5206\u5de5\uff1a
//   - Copilot\uff1a\u4eba\u5728\u73af\u4e2d\u7684\u5bf9\u8bdd\u5f0f\u534f\u4f5c\uff0c\u6bcf\u6b65\u9700\u8981\u4eba\u770b\u7740\uff1b
//   - AgentX\uff1a\u4e00\u6b21\u4e0b\u8fbe\u4e00\u4e2a**\u76ee\u6807**\uff0c\u81ea\u5df1\u62c6\u6210\u610f\u56fe\u5e76\u987a\u5e8f\u6267\u884c\uff0c\u8fc7\u7a0b\u4e0e\u4ea7\u7269\u5168\u90e8\u843d\u5e93\u3002
//
// M1 \u7684\u5b89\u5168\u8fb9\u754c\uff1a**\u53ea\u81ea\u52a8\u6267\u884c\u53ea\u8bfb\u5de5\u5177**\uff08LevelRead\uff09\u3002\u4f1a\u5f71\u54cd\u76ee\u6807\u7684\u5de5\u5177
// \uff08confirm/danger\uff0c\u5982\u4e0b\u53d1\u547d\u4ee4\u3001\u6784\u5efa\u8f7d\u8377\uff09\u4e0d\u4f1a\u88ab AgentX \u81ea\u52a8\u6267\u884c\uff1a\u5b83\u4f1a\u88ab\u6807\u6210 skipped \u5e76\u5199\u660e\u539f\u56e0\uff0c
// \u9700\u8981\u4eba\u5230 Copilot/\u754c\u9762\u91cc\u5e26\u5ba1\u6279\u5730\u6267\u884c\u3002\u8fd9\u662f\u201c\u5168\u80fd\u201d\u4e0e\u201c\u4e0d\u4f1a\u81ea\u5df1\u8dd1\u98de\u201d\u7684\u5e73\u8861\u70b9\u3002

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

// agentxAllowedTools M1 \u5141\u8bb8\u81ea\u52a8\u6267\u884c\u7684\u5de5\u5177\uff08\u5747\u4e3a\u53ea\u8bfb\uff09\u3002
// \u65b0\u589e\u5de5\u5177\u65f6\u5fc5\u987b\u540c\u65f6\u5728\u8fd9\u91cc\u4e0e\u6ce8\u518c\u8868\u91cc\u767b\u8bb0\uff0c\u5426\u5219 AgentX \u4e0d\u4f1a\u6267\u884c\u5b83\u3002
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

// agentxRunning \u9632\u6b62\u540c\u4e00 goal \u88ab\u5e76\u53d1\u8dd1\u4e24\u4e2a worker\u3002
var agentxRunning sync.Map

// ---- \u8bf7\u6c42/\u54cd\u5e94 ----

type agentxStartReq struct {
	Objective string `json:"objective"`
	MaxSteps  int    `json:"max_steps"`
}

// startAgentXGoalHandler POST /api/v1/agentx/goals
func (s *Server) startAgentXGoalHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	db := database.Get()
	if db == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "\u5f53\u524d\u90e8\u7f72\u6ca1\u6709\u6570\u636e\u5e93\uff0cC2-Agent \u9700\u8981\u843d\u5e93\u624d\u80fd\u8ddf\u8e2a\u76ee\u6807/\u610f\u56fe")
		return
	}
	var req agentxStartReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	objective := strings.TrimSpace(req.Objective)
	if objective == "" {
		writeJSONError(w, http.StatusBadRequest, "objective \u5fc5\u586b")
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

// planAgentXIntents \u4f18\u5148\u7528 LLM \u62c6\u89e3\uff1bLLM \u4e0d\u53ef\u7528/\u8f93\u51fa\u4e0d\u5408\u6cd5\u65f6\u7528\u786e\u5b9a\u6027\u62c6\u89e3\u3002
func (s *Server) planAgentXIntents(objective string, maxSteps int) []*database.AgentXIntent {
	if s.copilot != nil && s.copilot.Enabled() {
		if list := s.planAgentXWithLLM(objective, maxSteps); len(list) > 0 {
			return list
		}
	}
	// \u786e\u5b9a\u6027\u5151\u5e95\uff1a\u5148\u770b\u6709\u54ea\u4e9b\u4f1a\u8bdd\uff0c\u518d\u56de\u67e5\u5386\u53f2\uff0c\u6700\u540e\u81ea\u68c0\u4e0a\u7ebf\u53ef\u8fbe\u6027\u3002
	return []*database.AgentXIntent{
		{Title: "\u679a\u4e3e\u5f53\u524d\u5728\u7ebf\u4f1a\u8bdd", Tool: "session_list", ParamsJSON: "{}", Why: "\u5148\u786e\u8ba4\u76ee\u6807\u5728\u4e0d\u5728\u7ebf"},
		{Title: "\u56de\u67e5\u8fd1\u671f\u4efb\u52a1", Tool: "task_history", ParamsJSON: `{"limit":"10"}`, Why: "\u53d6\u8fd1\u671f\u56de\u6267\u4f5c\u8bc1\u636e"},
		{Title: "\u4e0a\u7ebf\u53ef\u8fbe\u6027\u81ea\u68c0", Tool: "reachability_diag", ParamsJSON: "{}", Why: "\u6392\u9664\u914d\u7f6e\u95ee\u9898"},
	}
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
	sys := "\u4f60\u662f C2 \u526f\u9a7e\u9a76\u7684\u8ba1\u5212\u5668\u3002\u628a\u7528\u6237\u76ee\u6807\u62c6\u6210\u4e0d\u8d85\u8fc7 " + fmt.Sprint(maxSteps) +
		" \u6b65\u7684**\u53ea\u8bfb**\u610f\u56fe\u3002\u53ea\u80fd\u7528\u8fd9\u4e9b\u5de5\u5177\uff1a" + strings.Join(tools, ", ") +
		"\u3002\u53ea\u8f93\u51fa JSON \u6570\u7ec4\uff0c\u5143\u7d20\uff1a{\"title\":\"\u4e2d\u6587\u77ed\u53e5\",\"tool\":\"\u5de5\u5177\u540d\",\"params\":{...},\"why\":\"\u4e3a\u4f55\u9700\u8981\"}\u3002\u4e0d\u8981\u8f93\u51fa\u4efb\u4f55\u5176\u5b83\u6587\u5b57\u3002"
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	reply, _, err := s.copilot.Chat(ctx, []ai.Message{
		{Role: "system", Content: sys},
		{Role: "user", Content: objective},
	})
	if err != nil {
		logging.Warn("agentx", "\u8ba1\u5212\u5668 LLM \u5931\u8d25\uff0c\u56de\u9000\u786e\u5b9a\u6027\u62c6\u89e3\uff1a%v", err)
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

// runAgentXGoal \u4e32\u884c\u6267\u884c\u610f\u56fe\u76f4\u5230\u6ca1\u6709 pending\u3002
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
			// \u6ca1\u6709 pending\uff1a\u7ed3\u675f
			reason := ""
			if failures > 0 {
				reason = fmt.Sprintf("%d \u4e2a\u610f\u56fe\u5931\u8d25", failures)
			}
			db.UpdateAgentXGoalStatus(goalID, "done", reason, time.Now().Unix())
			return
		}
		// \u5df2\u53d6\u6d88\uff1f
		if g, gerr := db.GetAgentXGoal(goalID); gerr == nil && g.Status == "cancelled" {
			return
		}

		started := time.Now().Unix()
		var params map[string]string
		if it.ParamsJSON != "" {
			_ = json.Unmarshal([]byte(it.ParamsJSON), &params)
		}

		// LevelRead \u4e4b\u5916\u7684\u5de5\u5177\uff1a\u4e0d\u81ea\u52a8\u6267\u884c\uff0c\u6807 skipped \u5e76\u8bf4\u660e
		if lv := mcp.Default().LevelOf(it.Tool); lv != mcp.LevelRead || !agentxAllowedTools[it.Tool] {
			msg := "\u8be5\u610f\u56fe\u9700\u8981\u4eba\u5ba1\u6279\uff08\u5de5\u5177 " + it.Tool + " \u4e0d\u5c5e\u53ea\u8bfb\u767d\u540d\u5355\uff09\uff0cAgentX \u4e0d\u81ea\u52a8\u6267\u884c"
			_ = db.FinishAgentXIntent(it.ID, "skipped", msg, "", started, time.Now().Unix())
			continue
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
			summary = summary[:2000] + `…(\u5df2\u622a\u65ad)`
		}
		sum := sha256.Sum256(blob)
		_ = db.FinishAgentXIntent(it.ID, "done", summary, "", started, time.Now().Unix())
		_ = db.AddAgentXEvidence(&database.AgentXEvidence{
			GoalID: goalID, IntentID: it.ID, Source: it.Tool,
			SHA256: hex.EncodeToString(sum[:]), Content: summary, CreatedAt: time.Now().Unix(),
		})
		_ = db.AddAgentXFact(&database.AgentXFact{
			GoalID: goalID, IntentID: it.ID, Kind: "observation",
			Content: it.Title + "\uff1a" + summarizeOutput(summary, 200), CreatedAt: time.Now().Unix(),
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
		writeJSONError(w, http.StatusServiceUnavailable, "\u65e0\u6570\u636e\u5e93")
		return
	}
	id := mux.Vars(r)["id"]
	goal, err := db.GetAgentXGoal(id)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "\u76ee\u6807\u4e0d\u5b58\u5728")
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
		writeJSONError(w, http.StatusServiceUnavailable, "\u65e0\u6570\u636e\u5e93")
		return
	}
	id := mux.Vars(r)["id"]
	if err := db.UpdateAgentXGoalStatus(id, "cancelled", "\u64cd\u4f5c\u5458\u624b\u52a8\u53d6\u6d88", time.Now().Unix()); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	json.NewEncoder(w).Encode(map[string]interface{}{"goal_id": id, "status": "cancelled"})
}

// agentXReportHandler GET /api/v1/agentx/goals/{id}/report\uff1a\u628a\u76ee\u6807+\u610f\u56fe+\u4e8b\u5b9e+\u8bc1\u636e\u6c47\u6210 markdown\u3002
func (s *Server) agentXReportHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	db := database.Get()
	if db == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "\u65e0\u6570\u636e\u5e93")
		return
	}
	id := mux.Vars(r)["id"]
	goal, err := db.GetAgentXGoal(id)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "\u76ee\u6807\u4e0d\u5b58\u5728")
		return
	}
	intents, _ := db.ListAgentXIntents(id)
	facts, _ := db.ListAgentXFacts(id)
	evidence, _ := db.ListAgentXEvidence(id)

	var b strings.Builder
	fmt.Fprintf(&b, "# C2-Agent \u884c\u52a8\u62a5\u544a\uff1a%s\n\n", goal.Objective)
	fmt.Fprintf(&b, "- \u76ee\u6807 ID\uff1a`%s`\n- \u72b6\u6001\uff1a%s\n- \u521b\u5efa\uff1a%s\n", goal.ID, goal.Status, time.Unix(goal.CreatedAt, 0).Format(time.RFC3339))
	if goal.StopReason != "" {
		fmt.Fprintf(&b, "- \u7ed3\u675f\u539f\u56e0\uff1a%s\n", goal.StopReason)
	}
	b.WriteString("\n## \u610f\u56fe\u4e0e\u6267\u884c\n\n| # | \u610f\u56fe | \u5de5\u5177 | \u72b6\u6001 | \u8bf4\u660e |\n|---|---|---|---|---|\n")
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
	b.WriteString("\n## \u4e8b\u5b9e\n\n")
	for _, f := range facts {
		fmt.Fprintf(&b, "- %s\n", f.Content)
	}
	b.WriteString("\n## \u8bc1\u636e\uff08sha256\uff09\n\n| \u6765\u6e90 | sha256 | \u91c7\u96c6\u65f6\u95f4 |\n|---|---|---|\n")
	for _, e := range evidence {
		fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", e.Source, e.SHA256[:16], time.Unix(e.CreatedAt, 0).Format(time.RFC3339))
	}
	b.WriteString("\n> \u672c\u62a5\u544a\u7531 AgentX \u81ea\u52a8\u751f\u6210\uff1b\u8bc1\u636e\u884c\u7684 sha256 \u5bf9\u5e94\u6bcf\u6b21\u5de5\u5177\u8c03\u7528\u7684\u5b8c\u6574\u8f93\u51fa\uff0c\u53ef\u7528 `GET /api/v1/agentx/goals/{id}` \u56de\u67e5\u539f\u6587\u3002\n")

	json.NewEncoder(w).Encode(map[string]interface{}{"goal_id": id, "markdown": b.String()})
}
