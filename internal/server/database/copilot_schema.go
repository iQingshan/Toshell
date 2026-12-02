package database

// 副驾驶会话持久化（v1.5.1 / issue #21-4）。
//
// 为什么放在库里：之前副驾驶的对话只存在页面内存里，切菜单/刷新就丢；
// 多任务场景下操作员需要"几个并行的对话"与"事后回看"。
//
// 设计取舍：消息存 JSON 数组（一个会话一行）而不拆表，因为：
//   - 副驾驶的消息带 tool_calls / 工具卡片等嵌套结构，拆表会把 schema 跟着前端演进而变得脆弱；
//   - 一次会话通常只有几十条消息，整体读写足够快。

var CopilotConversationSchema = []string{
	`CREATE TABLE IF NOT EXISTS copilot_conversations (
		id TEXT PRIMARY KEY,
		title TEXT NOT NULL,
		messages_json TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_copilot_conv_updated ON copilot_conversations(updated_at)`,
}

// CopilotConversation 一个副驾驶会话（标题 + 整个消息序列）。
type CopilotConversation struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	MessagesJSON string `json:"messages_json"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

// ListCopilotConversations 返回全部会话元数据（不含消息体，列表页用）。
func (d *Database) ListCopilotConversations() ([]*CopilotConversation, error) {
	rows, err := d.db.Query(`SELECT id, title, '', created_at, updated_at FROM copilot_conversations ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*CopilotConversation, 0, 16)
	for rows.Next() {
		c := &CopilotConversation{}
		if err := rows.Scan(&c.ID, &c.Title, &c.MessagesJSON, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetCopilotConversation 读一个会话（含消息体）。
func (d *Database) GetCopilotConversation(id string) (*CopilotConversation, error) {
	c := &CopilotConversation{}
	err := d.db.QueryRow(
		`SELECT id, title, messages_json, created_at, updated_at FROM copilot_conversations WHERE id = ?`, id,
	).Scan(&c.ID, &c.Title, &c.MessagesJSON, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// UpsertCopilotConversation 新建或覆盖一个会话（前端每轮对话后整体上报）。
func (d *Database) UpsertCopilotConversation(c *CopilotConversation) error {
	_, err := d.db.Exec(`
		INSERT INTO copilot_conversations (id, title, messages_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			title = excluded.title,
			messages_json = excluded.messages_json,
			updated_at = excluded.updated_at`,
		c.ID, c.Title, c.MessagesJSON, c.CreatedAt, c.UpdatedAt)
	return err
}

// DeleteCopilotConversation 删除一个会话。
func (d *Database) DeleteCopilotConversation(id string) error {
	_, err := d.db.Exec(`DELETE FROM copilot_conversations WHERE id = ?`, id)
	return err
}
