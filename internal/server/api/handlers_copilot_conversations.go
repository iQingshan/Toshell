package api

// \u526f\u9a7e\u9a76\u4f1a\u8bdd\u6301\u4e45\u5316\uff08v1.5.1 / issue #21-4\uff09\u3002
//
// \u524d\u7aef\u6bcf\u8f6e\u5bf9\u8bdd\u540e\u628a"\u6574\u4e2a\u6d88\u606f\u6570\u7ec4"\u6574\u4f53\u4e0a\u62a5\uff08POST/PUT \u540c\u4e00\u4e2a upsert\uff09\uff0c
// \u670d\u52a1\u7aef\u53ea\u8d1f\u8d23\u5b58\u3001\u5217\u3001\u5220\u3002\u6d88\u606f\u4f53\u7ed3\u6784\u7531\u524d\u7aef\u5b9a\u4e49\uff0c
// \u8fd9\u91cc\u4e0d\u89e3\u6790\uff08\u907f\u514d\u6bcf\u6b21\u52a0\u5b57\u6bb5\u90fd\u8981\u540c\u6b65\u4fee\u670d\u52a1\u7aef\uff09\u3002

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

// copilotConversationMaxBytes \u5355\u4e2a\u4f1a\u8bdd\u6d88\u606f\u4f53\u4e0a\u9650\uff08\u9632\u6b62\u628a\u6574\u4e2a\u5e93\u649e\u6ee1\uff09\u3002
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
		writeJSONError(w, http.StatusServiceUnavailable, "\u5f53\u524d\u90e8\u7f72\u6ca1\u6709\u6570\u636e\u5e93\uff0c\u526f\u9a7e\u9a76\u4f1a\u8bdd\u65e0\u6cd5\u670d\u52a1\u7aef\u6301\u4e45\u5316\uff08\u524d\u7aef\u4f1a\u7528\u672c\u5730\u7f13\u5b58\u515c\u5e95\uff09")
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
		writeJSONError(w, http.StatusRequestEntityTooLarge, "\u4f1a\u8bdd\u5185\u5bb9\u8d85\u8fc7 2 MiB\uff0c\u8bf7\u65b0\u5efa\u4f1a\u8bdd")
		return
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if len(req.Messages) == 0 || !json.Valid(req.Messages) {
		writeJSONError(w, http.StatusBadRequest, "messages \u5fc5\u987b\u662f\u5408\u6cd5 JSON \u6570\u7ec4")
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
		title = "\u672a\u547d\u540d\u4f1a\u8bdd"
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
		writeJSONError(w, http.StatusServiceUnavailable, "\u5f53\u524d\u90e8\u7f72\u6ca1\u6709\u6570\u636e\u5e93")
		return
	}
	c, err := db.GetCopilotConversation(mux.Vars(r)["id"])
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "\u4f1a\u8bdd\u4e0d\u5b58\u5728")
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
		writeJSONError(w, http.StatusServiceUnavailable, "\u5f53\u524d\u90e8\u7f72\u6ca1\u6709\u6570\u636e\u5e93")
		return
	}
	if err := db.DeleteCopilotConversation(mux.Vars(r)["id"]); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	json.NewEncoder(w).Encode(map[string]interface{}{"deleted": true})
}
