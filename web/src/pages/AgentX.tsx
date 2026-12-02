import { useEffect, useMemo, useState } from 'react'
import { Bot, CheckCircle2, Play, RefreshCw, XCircle, FileText, ChevronRight } from 'lucide-react'
import { agentxApi, type AgentXGoal, type AgentXIntent, type AgentXEvidence, type AgentXFact } from '../api'
import { useToast, ToastContainer } from '../components/Toast'
import './AgentX.css'

/**
 * C2-Agent 控制台（v1.5.0 / SOLUTION B 轨 M1+M2）。
 *
 * 一条链路：下达目标 → 计划器拆意图 → 执行器跑只读工具 → 事实/证据落库 → 导出报告。
 * 不在只读白名单里的意图会停在「待审批」，在这里点「批准」才会执行；点「拒绝」直接跳过。
 */
export function AgentX() {
  const { toasts, removeToast, ...toast } = useToast()
  const [objective, setObjective] = useState('')
  const [goals, setGoals] = useState<AgentXGoal[]>([])
  const [selected, setSelected] = useState<string>('')
  const [detail, setDetail] = useState<{
    goal: AgentXGoal
    intents: AgentXIntent[]
    facts: AgentXFact[]
    evidence: AgentXEvidence[]
  } | null>(null)
  const [busy, setBusy] = useState(false)
  const [report, setReport] = useState('')

  const loadGoals = async () => {
    try {
      const r = await agentxApi.list()
      setGoals(r.data?.goals || [])
      if (!selected && (r.data?.goals || []).length > 0) {
        setSelected(r.data!.goals[0].id)
      }
    } catch (e) {
      console.error(e)
    }
  }

  const loadDetail = async (id: string) => {
    if (!id) return
    try {
      const r = await agentxApi.get(id)
      setDetail(r.data as typeof detail)
    } catch (e) {
      console.error(e)
    }
  }

  useEffect(() => {
    void loadGoals()
    const iv = setInterval(() => { void loadGoals() }, 5000)
    return () => clearInterval(iv)
  }, [])

  useEffect(() => {
    void loadDetail(selected)
    setReport('')
  }, [selected])

  // 有「运行中」的目标时，详情也跟着刷新，操作员不用手点
  useEffect(() => {
    if (!selected) return
    const iv = setInterval(() => { void loadDetail(selected) }, 3000)
    return () => clearInterval(iv)
  }, [selected])

  const start = async () => {
    const obj = objective.trim()
    if (!obj) {
      toast.info('先写一句目标，比如：看看现在有哪些会话、最近任务和上线可达性')
      return
    }
    setBusy(true)
    try {
      const r = await agentxApi.start(obj, 5)
      const id = r.data?.goal_id || ''
      toast.success(`已下达目标（拆出 ${r.data?.intents ?? 0} 条意图）`)
      setObjective('')
      await loadGoals()
      if (id) setSelected(id)
    } catch (e) {
      toast.error('下达失败：' + (e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const approve = async (intentId: number, allow: boolean) => {
    if (!selected) return
    try {
      await agentxApi.approve(selected, intentId, allow)
      toast.success(allow ? '已批准，继续执行' : '已拒绝该意图')
      await loadDetail(selected)
    } catch (e) {
      toast.error('操作失败：' + (e as Error).message)
    }
  }

  const showReport = async () => {
    if (!selected) return
    try {
      const r = await agentxApi.report(selected)
      setReport(r.data?.markdown || '')
    } catch (e) {
      toast.error('生成报告失败：' + (e as Error).message)
    }
  }

  const statusTone = (s: string) => {
    if (s === 'done') return 'ok'
    if (s === 'failed') return 'bad'
    if (s === 'skipped') return 'warn'
    if (s === 'running') return 'info'
    return 'idle'
  }

  const stats = useMemo(() => {
    const intents = detail?.intents || []
    return {
      total: intents.length,
      done: intents.filter((i) => i.status === 'done').length,
      pendingApproval: intents.filter((i) => i.status === 'skipped').length,
    }
  }, [detail])

  return (
    <div className="agentx-page">
      <ToastContainer toasts={toasts} removeToast={removeToast} />
      <header className="agentx-header">
        <div className="agentx-title">
          <Bot size={20} />
          <h2>C2-Agent</h2>
          <span className="agentx-sub">下达目标 → 自动拆意图 → 执行/审批 → 证据与报告</span>
        </div>
        <button className="agentx-refresh" onClick={() => { void loadGoals(); void loadDetail(selected) }}>
          <RefreshCw size={14} /> 刷新
        </button>
      </header>

      <section className="agentx-start">
        <input
          value={objective}
          onChange={(e) => setObjective(e.target.value)}
          placeholder="例如：看看现在有哪些会话、最近任务和上线可达性"
          onKeyDown={(e) => { if (e.key === 'Enter' && !busy) void start() }}
        />
        <button className="primary" disabled={busy} onClick={() => void start()}>
          <Play size={14} /> {busy ? '拆解中…' : '下达目标'}
        </button>
      </section>

      <div className="agentx-body">
        <aside className="agentx-goals">
          <div className="agentx-section-title">目标（最近 30 条）</div>
          {goals.length === 0 && <div className="agentx-empty">还没有目标</div>}
          {goals.map((g) => (
            <button
              key={g.id}
              className={`agentx-goal ${selected === g.id ? 'active' : ''}`}
              onClick={() => setSelected(g.id)}
              title={g.objective}
            >
              <span className={`agentx-dot ${statusTone(g.status)}`} />
              <span className="agentx-goal-text">{g.objective}</span>
              <ChevronRight size={13} />
            </button>
          ))}
        </aside>

        <main className="agentx-detail">
          {!detail && <div className="agentx-empty">选一个目标看详情</div>}
          {detail && (
            <>
              <div className="agentx-summary">
                <div><span>状态</span><strong>{detail.goal.status}</strong></div>
                <div><span>意图</span><strong>{stats.done}/{stats.total} 完成</strong></div>
                <div><span>待审批</span><strong>{stats.pendingApproval}</strong></div>
                <div><span>证据</span><strong>{detail.evidence.length}</strong></div>
                <button className="agentx-report-btn" onClick={() => void showReport()}>
                  <FileText size={14} /> 生成报告
                </button>
              </div>

              <div className="agentx-section-title">意图</div>
              <table className="agentx-table">
                <thead>
                  <tr><th>#</th><th>意图</th><th>工具</th><th>状态</th><th>说明</th><th>操作</th></tr>
                </thead>
                <tbody>
                  {detail.intents.map((it) => (
                    <tr key={it.id}>
                      <td>{it.seq}</td>
                      <td>{it.title}</td>
                      <td><code>{it.tool}</code></td>
                      <td><span className={`agentx-chip ${statusTone(it.status)}`}>{it.status}</span></td>
                      <td className="agentx-note">{it.error || it.result_summary || it.why || '-'}</td>
                      <td>
                        {it.status === 'skipped' && (
                          <span className="agentx-actions">
                            <button title="批准执行" onClick={() => void approve(it.id, true)}><CheckCircle2 size={14} /></button>
                            <button title="拒绝" onClick={() => void approve(it.id, false)}><XCircle size={14} /></button>
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>

              <div className="agentx-section-title">事实</div>
              <ul className="agentx-facts">
                {detail.facts.length === 0 && <li className="agentx-empty">暂无</li>}
                {detail.facts.map((f) => <li key={f.id}>{f.content}</li>)}
              </ul>

              <div className="agentx-section-title">证据（sha256）</div>
              <table className="agentx-table">
                <thead><tr><th>来源</th><th>sha256</th><th>摘要</th></tr></thead>
                <tbody>
                  {detail.evidence.map((e) => (
                    <tr key={e.id}>
                      <td><code>{e.source}</code></td>
                      <td className="agentx-sha">{(e.sha256 || '').slice(0, 16)}…</td>
                      <td className="agentx-note">{e.content.slice(0, 120)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>

              {report && (
                <>
                  <div className="agentx-section-title">报告（markdown）</div>
                  <pre className="agentx-report">{report}</pre>
                </>
              )}
            </>
          )}
        </main>
      </div>
    </div>
  )
}
