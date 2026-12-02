package database

// C2-Agent \u7684\u6301\u4e45\u5316\u5c42\uff08v1.5.0\uff0cSOLUTION B \u8f68 M1\uff09\u3002
//
// \u56db\u5f20\u8868\u5bf9\u5e94 ARTEX \u5f0f\u7684"\u884c\u52a8\u56fe"\uff1agoal\uff08\u76ee\u6807\uff09\u2192 intent\uff08\u610f\u56fe\uff09\u2192 fact / evidence\uff08\u4e8b\u5b9e\u4e0e\u8bc1\u636e\uff09\u3002
// \u8bbe\u8ba1\u53d6\u820d\uff1a\u4e0d\u5efa\u56fe\u5f0f\u5b58\u50a8\uff08\u6ca1\u6709\u56fe\u6570\u636e\u5e93\uff09\uff0c\u7528\u5916\u952e + \u7d22\u5f15\u8868\u8fbe\u5c42\u7ea7\uff1b\u67e5\u8be2\u9762\u53ea\u6709
// "\u6309 goal \u53d6\u5168\u90e8" \u4e0e"\u6309\u72b6\u6001\u53d6\u5f85\u6267\u884c"\uff0c\u8db3\u591f M1 \u7684\u89c4\u6a21\u3002

var AgentXSchema = []string{
	`CREATE TABLE IF NOT EXISTS agentx_goals (
		id TEXT PRIMARY KEY,
		objective TEXT NOT NULL,
		status TEXT NOT NULL,
		stop_reason TEXT,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS agentx_intents (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		goal_id TEXT NOT NULL,
		seq INTEGER NOT NULL,
		title TEXT NOT NULL,
		tool TEXT NOT NULL,
		params_json TEXT NOT NULL,
		why TEXT,
		status TEXT NOT NULL,
		result_summary TEXT,
		error TEXT,
		started_at INTEGER,
		finished_at INTEGER
	)`,
	`CREATE TABLE IF NOT EXISTS agentx_facts (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		goal_id TEXT NOT NULL,
		intent_id INTEGER,
		kind TEXT NOT NULL,
		content TEXT NOT NULL,
		created_at INTEGER NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS agentx_evidence (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		goal_id TEXT NOT NULL,
		intent_id INTEGER,
		source TEXT NOT NULL,
		sha256 TEXT,
		content TEXT NOT NULL,
		created_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_agentx_intents_goal ON agentx_intents(goal_id)`,
	`CREATE INDEX IF NOT EXISTS idx_agentx_facts_goal ON agentx_facts(goal_id)`,
	`CREATE INDEX IF NOT EXISTS idx_agentx_evidence_goal ON agentx_evidence(goal_id)`,
}

// AgentXGoal \u4e00\u6b21"\u4efb\u52a1\u76ee\u6807"\u3002
type AgentXGoal struct {
	ID         string `json:"id"`
	Objective  string `json:"objective"`
	Status     string `json:"status"` // running / done / failed / cancelled / awaiting_consent
	StopReason string `json:"stop_reason,omitempty"`
	CreatedAt  int64  `json:"created_at"`
	UpdatedAt  int64  `json:"updated_at"`
}

// AgentXIntent \u4e00\u4e2a"\u610f\u56fe"\uff08\u5bf9\u5e94\u4e00\u6b21\u5de5\u5177\u8c03\u7528\uff09\u3002
type AgentXIntent struct {
	ID            int64  `json:"id"`
	GoalID        string `json:"goal_id"`
	Seq           int    `json:"seq"`
	Title         string `json:"title"`
	Tool          string `json:"tool"`
	ParamsJSON    string `json:"params_json"`
	Why           string `json:"why,omitempty"`
	Status        string `json:"status"` // pending / running / done / failed / skipped
	ResultSummary string `json:"result_summary,omitempty"`
	Error         string `json:"error,omitempty"`
	StartedAt     int64  `json:"started_at,omitempty"`
	FinishedAt    int64  `json:"finished_at,omitempty"`
}

// AgentXFact \u4e00\u6761\u4e8b\u5b9e\uff08\u5982\uff1a\u5728 3 \u53f0\u4e3b\u673a\u4e0a\u53d6\u5230 whoami\uff09\u3002
type AgentXFact struct {
	ID        int64  `json:"id"`
	GoalID    string `json:"goal_id"`
	IntentID  int64  `json:"intent_id,omitempty"`
	Kind      string `json:"kind"`
	Content   string `json:"content"`
	CreatedAt int64  `json:"created_at"`
}

// AgentXEvidence \u4e00\u6761\u8bc1\u636e\uff08\u5e26 sha256\uff0c\u652f\u6301\u62a5\u544a\u56de\u67e5\uff09\u3002
type AgentXEvidence struct {
	ID        int64  `json:"id"`
	GoalID    string `json:"goal_id"`
	IntentID  int64  `json:"intent_id,omitempty"`
	Source    string `json:"source"`
	SHA256    string `json:"sha256,omitempty"`
	Content   string `json:"content"`
	CreatedAt int64  `json:"created_at"`
}

// CreateAgentXGoal \u843d\u5e93\u4e00\u4e2a\u76ee\u6807\u3002
func (d *Database) CreateAgentXGoal(g *AgentXGoal) error {
	_, err := d.db.Exec(`INSERT INTO agentx_goals (id, objective, status, stop_reason, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)`, g.ID, g.Objective, g.Status, g.StopReason, g.CreatedAt, g.UpdatedAt)
	return err
}

// UpdateAgentXGoalStatus \u66f4\u65b0\u76ee\u6807\u72b6\u6001\u3002
func (d *Database) UpdateAgentXGoalStatus(id, status, reason string, updatedAt int64) error {
	_, err := d.db.Exec(`UPDATE agentx_goals SET status = ?, stop_reason = ?, updated_at = ? WHERE id = ?`,
		status, reason, updatedAt, id)
	return err
}

// ListAgentXGoals \u5217\u51fa\u76ee\u6807\uff08\u65b0\u7684\u5728\u524d\uff09\u3002
func (d *Database) ListAgentXGoals(limit int) ([]*AgentXGoal, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := d.db.Query(`SELECT id, objective, status, COALESCE(stop_reason,''), created_at, updated_at
		FROM agentx_goals ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*AgentXGoal, 0, limit)
	for rows.Next() {
		g := &AgentXGoal{}
		if err := rows.Scan(&g.ID, &g.Objective, &g.Status, &g.StopReason, &g.CreatedAt, &g.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// GetAgentXGoal \u8bfb\u4e00\u4e2a\u76ee\u6807\u3002
func (d *Database) GetAgentXGoal(id string) (*AgentXGoal, error) {
	g := &AgentXGoal{}
	err := d.db.QueryRow(`SELECT id, objective, status, COALESCE(stop_reason,''), created_at, updated_at
		FROM agentx_goals WHERE id = ?`, id).
		Scan(&g.ID, &g.Objective, &g.Status, &g.StopReason, &g.CreatedAt, &g.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return g, nil
}

// AddAgentXIntents \u6279\u91cf\u5199\u5165\u610f\u56fe\uff08planner \u4ea7\u51fa\u540e\u4e00\u6b21\u6027\u5199\uff09\u3002
func (d *Database) AddAgentXIntents(goalID string, items []*AgentXIntent) error {
	tx, err := d.db.Begin()
	if err != nil {
		return err
	}
	for i, it := range items {
		if _, err := tx.Exec(`INSERT INTO agentx_intents
			(goal_id, seq, title, tool, params_json, why, status) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			goalID, i+1, it.Title, it.Tool, it.ParamsJSON, it.Why, "pending"); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// ListAgentXIntents \u6309 goal \u53d6\u610f\u56fe\uff08\u6309 seq \u6392\u5e8f\uff09\u3002
func (d *Database) ListAgentXIntents(goalID string) ([]*AgentXIntent, error) {
	rows, err := d.db.Query(`SELECT id, goal_id, seq, title, tool, params_json, COALESCE(why,''),
		status, COALESCE(result_summary,''), COALESCE(error,''), COALESCE(started_at,0), COALESCE(finished_at,0)
		FROM agentx_intents WHERE goal_id = ? ORDER BY seq`, goalID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*AgentXIntent, 0, 8)
	for rows.Next() {
		it := &AgentXIntent{}
		if err := rows.Scan(&it.ID, &it.GoalID, &it.Seq, &it.Title, &it.Tool, &it.ParamsJSON, &it.Why,
			&it.Status, &it.ResultSummary, &it.Error, &it.StartedAt, &it.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// NextPendingAgentXIntent \u53d6\u4e0b\u4e00\u6761 pending \u610f\u56fe\uff08worker \u7528\uff09\u3002
func (d *Database) NextPendingAgentXIntent(goalID string) (*AgentXIntent, error) {
	it := &AgentXIntent{}
	err := d.db.QueryRow(`SELECT id, goal_id, seq, title, tool, params_json, COALESCE(why,''),
		status, COALESCE(result_summary,''), COALESCE(error,''), COALESCE(started_at,0), COALESCE(finished_at,0)
		FROM agentx_intents WHERE goal_id = ? AND status = 'pending' ORDER BY seq LIMIT 1`, goalID).
		Scan(&it.ID, &it.GoalID, &it.Seq, &it.Title, &it.Tool, &it.ParamsJSON, &it.Why,
			&it.Status, &it.ResultSummary, &it.Error, &it.StartedAt, &it.FinishedAt)
	if err != nil {
		return nil, err
	}
	return it, nil
}

// FinishAgentXIntent \u6807\u8bb0\u610f\u56fe\u7ed3\u675f\u3002
func (d *Database) FinishAgentXIntent(id int64, status, summary, errMsg string, started, finished int64) error {
	_, err := d.db.Exec(`UPDATE agentx_intents SET status = ?, result_summary = ?, error = ?, started_at = ?, finished_at = ?
		WHERE id = ?`, status, summary, errMsg, started, finished, id)
	return err
}

// AddAgentXFact \u8bb0\u4e00\u6761\u4e8b\u5b9e\u3002
func (d *Database) AddAgentXFact(f *AgentXFact) error {
	_, err := d.db.Exec(`INSERT INTO agentx_facts (goal_id, intent_id, kind, content, created_at) VALUES (?, ?, ?, ?, ?)`,
		f.GoalID, f.IntentID, f.Kind, f.Content, f.CreatedAt)
	return err
}

// AddAgentXEvidence \u8bb0\u4e00\u6761\u8bc1\u636e\u3002
func (d *Database) AddAgentXEvidence(e *AgentXEvidence) error {
	_, err := d.db.Exec(`INSERT INTO agentx_evidence (goal_id, intent_id, source, sha256, content, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`, e.GoalID, e.IntentID, e.Source, e.SHA256, e.Content, e.CreatedAt)
	return err
}

// ListAgentXFacts \u6309 goal \u53d6\u4e8b\u5b9e\u3002
func (d *Database) ListAgentXFacts(goalID string) ([]*AgentXFact, error) {
	rows, err := d.db.Query(`SELECT id, goal_id, COALESCE(intent_id,0), kind, content, created_at
		FROM agentx_facts WHERE goal_id = ? ORDER BY id`, goalID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*AgentXFact, 0, 16)
	for rows.Next() {
		f := &AgentXFact{}
		if err := rows.Scan(&f.ID, &f.GoalID, &f.IntentID, &f.Kind, &f.Content, &f.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// ListAgentXEvidence \u6309 goal \u53d6\u8bc1\u636e\u3002
func (d *Database) ListAgentXEvidence(goalID string) ([]*AgentXEvidence, error) {
	rows, err := d.db.Query(`SELECT id, goal_id, COALESCE(intent_id,0), source, COALESCE(sha256,''), content, created_at
		FROM agentx_evidence WHERE goal_id = ? ORDER BY id`, goalID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]*AgentXEvidence, 0, 16)
	for rows.Next() {
		e := &AgentXEvidence{}
		if err := rows.Scan(&e.ID, &e.GoalID, &e.IntentID, &e.Source, &e.SHA256, &e.Content, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
