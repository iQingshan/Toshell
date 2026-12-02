package database

// C2-Agent 的持久化层（v1.5.0，SOLUTION B 轨 M1）。
//
// 四张表对应 ARTEX 式的"行动图"：goal（目标）→ intent（意图）→ fact / evidence（事实与证据）。
// 设计取舍：不建图式存储（没有图数据库），用外键 + 索引表达层级；查询面只有
// "按 goal 取全部" 与"按状态取待执行"，足够 M1 的规模。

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
		finished_at INTEGER,
		override INTEGER DEFAULT 0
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

// AgentXGoal 一次"任务目标"。
type AgentXGoal struct {
	ID         string `json:"id"`
	Objective  string `json:"objective"`
	Status     string `json:"status"` // running / done / failed / cancelled / awaiting_consent
	StopReason string `json:"stop_reason,omitempty"`
	CreatedAt  int64  `json:"created_at"`
	UpdatedAt  int64  `json:"updated_at"`
}

// AgentXIntent 一个"意图"（对应一次工具调用）。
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

// AgentXFact 一条事实（如：在 3 台主机上取到 whoami）。
type AgentXFact struct {
	ID        int64  `json:"id"`
	GoalID    string `json:"goal_id"`
	IntentID  int64  `json:"intent_id,omitempty"`
	Kind      string `json:"kind"`
	Content   string `json:"content"`
	CreatedAt int64  `json:"created_at"`
}

// AgentXEvidence 一条证据（带 sha256，支持报告回查）。
type AgentXEvidence struct {
	ID        int64  `json:"id"`
	GoalID    string `json:"goal_id"`
	IntentID  int64  `json:"intent_id,omitempty"`
	Source    string `json:"source"`
	SHA256    string `json:"sha256,omitempty"`
	Content   string `json:"content"`
	CreatedAt int64  `json:"created_at"`
}

// CreateAgentXGoal 落库一个目标。
func (d *Database) CreateAgentXGoal(g *AgentXGoal) error {
	_, err := d.db.Exec(`INSERT INTO agentx_goals (id, objective, status, stop_reason, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?)`, g.ID, g.Objective, g.Status, g.StopReason, g.CreatedAt, g.UpdatedAt)
	return err
}

// UpdateAgentXGoalStatus 更新目标状态。
func (d *Database) UpdateAgentXGoalStatus(id, status, reason string, updatedAt int64) error {
	_, err := d.db.Exec(`UPDATE agentx_goals SET status = ?, stop_reason = ?, updated_at = ? WHERE id = ?`,
		status, reason, updatedAt, id)
	return err
}

// ListAgentXGoals 列出目标（新的在前）。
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

// GetAgentXGoal 读一个目标。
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

// AddAgentXIntents 批量写入意图（planner 产出后一次性写）。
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

// ListAgentXIntents 按 goal 取意图（按 seq 排序）。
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

// NextPendingAgentXIntent 取下一条 pending 意图（worker 用）。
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

// FinishAgentXIntent 标记意图结束。
func (d *Database) FinishAgentXIntent(id int64, status, summary, errMsg string, started, finished int64) error {
	_, err := d.db.Exec(`UPDATE agentx_intents SET status = ?, result_summary = ?, error = ?, started_at = ?, finished_at = ?
		WHERE id = ?`, status, summary, errMsg, started, finished, id)
	return err
}

// AddAgentXFact 记一条事实。
func (d *Database) AddAgentXFact(f *AgentXFact) error {
	_, err := d.db.Exec(`INSERT INTO agentx_facts (goal_id, intent_id, kind, content, created_at) VALUES (?, ?, ?, ?, ?)`,
		f.GoalID, f.IntentID, f.Kind, f.Content, f.CreatedAt)
	return err
}

// AddAgentXEvidence 记一条证据。
func (d *Database) AddAgentXEvidence(e *AgentXEvidence) error {
	_, err := d.db.Exec(`INSERT INTO agentx_evidence (goal_id, intent_id, source, sha256, content, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`, e.GoalID, e.IntentID, e.Source, e.SHA256, e.Content, e.CreatedAt)
	return err
}

// ListAgentXFacts 按 goal 取事实。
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

// ListAgentXEvidence 按 goal 取证据。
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

// ApproveAgentXIntent 人工批准一条意图：重置为 pending 并打上 override 标记（
// 即使工具不在只读白名单也允许 worker 执行）。
func (d *Database) ApproveAgentXIntent(id int64) error {
	_, err := d.db.Exec(`UPDATE agentx_intents SET status = 'pending', override = 1, error = '', result_summary = ''
		WHERE id = ?`, id)
	return err
}

// IntentOverride 读一条意图是否已被人工批准。
func (d *Database) IntentOverride(id int64) (bool, error) {
	var ov int
	err := d.db.QueryRow(`SELECT COALESCE(override,0) FROM agentx_intents WHERE id = ?`, id).Scan(&ov)
	if err != nil {
		return false, err
	}
	return ov == 1, nil
}
