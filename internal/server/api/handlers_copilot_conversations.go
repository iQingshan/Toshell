package api

// 副驾驶会话持久化（v1.5.1 / issue #21-4）。
//
// 前端每轮对话后把"整个消息数组"整体上报（POST/PUT 同一个 upsert），
// 服务端只负责存、列、删。消息体结构由前端定义，
// 这里不解析（避免每次加字段都要同步修服务端）。

import (
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"
	"toshell/internal/server/database"
)

// copilotConversationMaxBytes 单个会话消息体上限（防止把整个库撞满）。
const copilotConversationMaxBytes = 2 << 20 // 2 MiB

// listCopilotConversationsHandler GET /api/v1/copilot/conversations
func (s *Server) listCopilotConversationsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	db := database.Get()
	if db == nil {
		json.NewEncoder(w).Encode(map[string]interface{}{"conversations": []interface{}{}, "available": false})
		return
	}
	rows, err := db.ListCopilotConversations()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	json.NewEncoder(w).Encode(map[string]interface{}{"conversations": rows, "available": true})
}

// upsertCopilotConversationHandler POST /api/v1/copilot/conversations
func (s *Server) upsertCopilotConversationHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	db := database.Get()
	if db == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "当前部署没有数据库，副驾驶会话无法服务端持久化（前端会用本地缓存兜底）")
		return
	}

	var req struct {
		ID       string          `json:"id"`
		Title    string          `json:"title"`
		Messages json.RawMessage `json:"messages"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, copilotConversationMaxBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid body")
		return
	}
	if len(body) > copilotConversationMaxBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "会话内容超过 2 MiB，请新建会话")
		return
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Messages) == 0 || !json.Valid(req.Messages) {
		writeJSONError(w, http.StatusBadRequest, "messages 必须是合法 JSON 数组")
		return
	}

	now := time.Now().Unix()
	id := strings.TrimSpace(req.ID)
	if id == "" {
		raw := make([]byte, 12)
		if _, err := cryptorand.Read(raw); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "id generation failed")
			return
		}
		id = hex.EncodeToString(raw)
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = "未命名会话"
	}
	if len(title) > 120 {
		title = title[:120]
	}

	created := now
	if old, err := db.GetCopilotConversation(id); err == nil && old != nil && old.CreatedAt > 0 {
		created = old.CreatedAt
	}
	if err := db.UpsertCopilotConversation(&database.CopilotConversation{
		ID: id, Title: title, MessagesJSON: string(req.Messages), CreatedAt: created, UpdatedAt: now,
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	json.NewEncoder(w).Encode(map[string]interface{}{"id": id, "title": title, "updated_at": now})
}

// getCopilotConversationHandler GET /api/v1/copilot/conversations/{id}
func (s *Server) getCopilotConversationHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	db := database.Get()
	if db == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "当前部署没有数据库")
		return
	}
	c, err := db.GetCopilotConversation(mux.Vars(r)["id"])
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "会话不存在")
		return
	}
	msgs := json.RawMessage(c.MessagesJSON)
	if !json.Valid(msgs) {
		msgs = json.RawMessage("[]")
	}
	json.NewEncoder(w).Encode(map[string]interface{}{
		"id": c.ID, "title": c.Title, "messages": msgs,
		"created_at": c.CreatedAt, "updated_at": c.UpdatedAt,
	})
}

// deleteCopilotConversationHandler DELETE /api/v1/copilot/conversations/{id}
func (s *Server) deleteCopilotConversationHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	db := database.Get()
	if db == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "当前部署没有数据库")
		return
	}
	if err := db.DeleteCopilotConversation(mux.Vars(r)["id"]); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	json.NewEncoder(w).Encode(map[string]interface{}{"deleted": true})
}
