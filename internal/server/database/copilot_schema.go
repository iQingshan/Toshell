package database

// \u526f\u9a7e\u9a76\u4f1a\u8bdd\u6301\u4e45\u5316\uff08v1.5.1 / issue #21-4\uff09\u3002
//
// \u4e3a\u4ec0\u4e48\u653e\u5728\u5e93\u91cc\uff1a\u4e4b\u524d\u526f\u9a7e\u9a76\u7684\u5bf9\u8bdd\u53ea\u5b58\u5728\u9875\u9762\u5185\u5b58\u91cc\uff0c\u5207\u83dc\u5355/\u5237\u65b0\u5c31\u4e22\uff1b
// \u591a\u4efb\u52a1\u573a\u666f\u4e0b\u64cd\u4f5c\u5458\u9700\u8981"\u51e0\u4e2a\u5e76\u884c\u7684\u5bf9\u8bdd"\u4e0e"\u4e8b\u540e\u56de\u770b"\u3002
//
// \u8bbe\u8ba1\u53d6\u820d\uff1a\u6d88\u606f\u5b58 JSON \u6570\u7ec4\uff08\u4e00\u4e2a\u4f1a\u8bdd\u4e00\u884c\uff09\u800c\u4e0d\u62c6\u8868\uff0c\u56e0\u4e3a\uff1a
//   - \u526f\u9a7e\u9a76\u7684\u6d88\u606f\u5e26 tool_calls / \u5de5\u5177\u5361\u7247\u7b49\u5d4c\u5957\u7ed3\u6784\uff0c\u62c6\u8868\u4f1a\u628a schema \u8ddf\u7740\u524d\u7aef\u6f14\u8fdb\u800c\u53d8\u5f97\u8106\u5f31\uff1b
//   - \u4e00\u6b21\u4f1a\u8bdd\u901a\u5e38\u53ea\u6709\u51e0\u5341\u6761\u6d88\u606f\uff0c\u6574\u4f53\u8bfb\u5199\u8db3\u591f\u5feb\u3002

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

// CopilotConversation \u4e00\u4e2a\u526f\u9a7e\u9a76\u4f1a\u8bdd\uff08\u6807\u9898 + \u6574\u4e2a\u6d88\u606f\u5e8f\u5217\uff09\u3002
type CopilotConversation struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	MessagesJSON string `json:"messages_json"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

// ListCopilotConversations \u8fd4\u56de\u5168\u90e8\u4f1a\u8bdd\u5143\u6570\u636e\uff08\u4e0d\u542b\u6d88\u606f\u4f53\uff0c\u5217\u8868\u9875\u7528\uff09\u3002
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

// GetCopilotConversation \u8bfb\u4e00\u4e2a\u4f1a\u8bdd\uff08\u542b\u6d88\u606f\u4f53\uff09\u3002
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

// UpsertCopilotConversation \u65b0\u5efa\u6216\u8986\u76d6\u4e00\u4e2a\u4f1a\u8bdd\uff08\u524d\u7aef\u6bcf\u8f6e\u5bf9\u8bdd\u540e\u6574\u4f53\u4e0a\u62a5\uff09\u3002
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

// DeleteCopilotConversation \u5220\u9664\u4e00\u4e2a\u4f1a\u8bdd\u3002
func (d *Database) DeleteCopilotConversation(id string) error {
	_, err := d.db.Exec(`DELETE FROM copilot_conversations WHERE id = ?`, id)
	return err
}
