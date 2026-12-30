import { useState, useEffect, useRef, useCallback, forwardRef, useImperativeHandle } from 'react'
import { Terminal as XTerm } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { Wifi, WifiOff, Trash2, Loader2, Maximize2, Minimize2, ExternalLink, Copy, Download } from 'lucide-react'
import '@xterm/xterm/css/xterm.css'
import './Terminal.css'

/** 复制文本到剪贴板：优先 Clipboard API，非安全上下文（http 部署）退回 execCommand。 */
function copyTextToClipboard(text: string): Promise<boolean> {
  if (!text) return Promise.resolve(false)
  const fallback = () => {
    try {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.style.position = 'fixed'
      ta.style.left = '-9999px'
      ta.style.top = '0'
      document.body.appendChild(ta)
      ta.focus()
      ta.select()
      const ok = document.execCommand('copy')
      document.body.removeChild(ta)
      return ok
    } catch {
      return false
    }
  }
  const clip = typeof navigator !== 'undefined' ? navigator.clipboard : undefined
  if (clip && window.isSecureContext) {
    return clip.writeText(text).then(() => true).catch(() => fallback())
  }
  return Promise.resolve(fallback())
}

/** 粗粒度去掉 ANSI 转义（导出历史用；保留原始可视文本）。 */
function stripAnsi(s: string): string {
  return s.replace(/\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g, '').replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, '')
}

export interface TerminalProps {
  /** WebSocket shell path, e.g. /api/v1/sessions/{id}/shell */
  wsPath: string
  /** Display title */
  title?: string
  /** Substring of the title to highlight (e.g. hostname) */
  titleHighlight?: string
  /**
   * 输出历史持久化的 key（v1.5.1 / issue #21-3）。
   * 传了就按这个 key 把最近的输出存进 localStorage，切菜单/刷新/重连后自动回填；
   * 不传则保持旧行为（纯内存）。
   */
  persistKey?: string
  /** Whether to auto-connect */
  autoConnect?: boolean
  /** Called when connection state changes */
  onConnectionChange?: (connected: boolean) => void
  /** Session ID for the shell connection */
  sessionId?: string
  /** Show open-in-new-tab button */
  showNewTab?: boolean
  /** Called when server pushes a CWD marker message (\x00CWD\x00<dir>) */
  onCWDChange?: (cwd: string) => void
  /** Follow global data-theme (dark/light) for xterm colors. Default false keeps classic dark look */
  followTheme?: boolean
}

export interface TerminalHandle {
  /** Inject raw text into the shell input stream (e.g. a cd command) */
  sendText: (text: string) => void
}

// xterm color themes
const XTERM_THEMES: Record<'dark' | 'light', Record<string, string>> = {
  dark: {
    background: '#1a1a2e',
    foreground: '#e0e0e0',
    cursor: '#e94560',
    cursorAccent: '#1a1a2e',
    // 半透明选区：以前是实色 #3a3a5c，xterm 的选区层叠在文字上方时会像"蒙层盖字"（issue #24）
    selectionBackground: 'rgba(99, 102, 241, 0.40)',
    selectionInactiveBackground: 'rgba(99, 102, 241, 0.25)',
    black: '#1a1a2e',
    red: '#e94560',
    green: '#0f9d58',
    yellow: '#f4b400',
    blue: '#4285f4',
    magenta: '#aa46bb',
    cyan: '#24c1e0',
    white: '#e0e0e0',
    brightBlack: '#4a4a6a',
    brightRed: '#ff6b81',
    brightGreen: '#34c759',
    brightYellow: '#ffd60a',
    brightBlue: '#64b5f6',
    brightMagenta: '#ce93d8',
    brightCyan: '#4dd0e1',
    brightWhite: '#ffffff',
  },
  light: {
    background: '#ffffff',
    foreground: '#1a1a1a',
    cursor: '#6366f1',
    cursorAccent: '#ffffff',
    selectionBackground: 'rgba(99, 102, 241, 0.25)',
    selectionInactiveBackground: 'rgba(99, 102, 241, 0.15)',
    black: '#000000',
    red: '#dc2626',
    green: '#16a34a',
    yellow: '#d97706',
    blue: '#2563eb',
    magenta: '#9333ea',
    cyan: '#0891b2',
    white: '#e5e5e5',
    brightBlack: '#71717a',
    brightRed: '#ef4444',
    brightGreen: '#22c55e',
    brightYellow: '#f59e0b',
    brightBlue: '#3b82f6',
    brightMagenta: '#a855f7',
    brightCyan: '#06b6d4',
    brightWhite: '#ffffff',
  },
}

export const TerminalComponent = forwardRef<TerminalHandle, TerminalProps>(function TerminalComponent(
  {
    wsPath,
    title,
    autoConnect = false,
    onConnectionChange,
    sessionId,
    showNewTab = false,
    onCWDChange,
    followTheme = false,
    titleHighlight,
    persistKey,
  }: TerminalProps,
  ref,
) {
  const [connected, setConnected] = useState(false)
  const [connecting, setConnecting] = useState(false)
  const [maximized, setMaximized] = useState(false)
  // 始终使用暗黑主题，不跟随全局亮色
  const [themeMode, setThemeMode] = useState<'dark' | 'light'>('dark')
  const terminalRef = useRef<HTMLDivElement>(null)
  const xtermRef = useRef<XTerm | null>(null)
  const fitAddonRef = useRef<FitAddon | null>(null)
  const wsRef = useRef<WebSocket | null>(null)
  const connectedRef = useRef(false)
  const onCWDChangeRef = useRef(onCWDChange)
  const themeModeRef = useRef(themeMode)
  // 输出历史（v1.5.1 #21-3）：按 persistKey 存 localStorage，限长 400 KB，
  // 避免长时间跑命令把存储撞爆。
  const historyRef = useRef<string>('')
  const saveTimerRef = useRef<number | null>(null)
  // issue #24：Shell 回显模式由服务端用 \x00MODE\x00 控制帧下发。
  //   remote-echo = Linux/macOS PTY，自己回显/行编辑，前端只透传按键；
  //   local-echo  = Windows cmd.exe 管道，不回显，前端保留本地行编辑。
  const shellModeRef = useRef<'remote-echo' | 'local-echo'>('remote-echo')
  const [hint, setHint] = useState('')
  const [hasSelection, setHasSelection] = useState(false)

  const persistHistory = useCallback(() => {
    if (!persistKey) return
    if (saveTimerRef.current) window.clearTimeout(saveTimerRef.current)
    saveTimerRef.current = window.setTimeout(() => {
      try {
        let buf = historyRef.current
        const MAX = 400 * 1024
        if (buf.length > MAX) buf = buf.slice(buf.length - MAX)
        localStorage.setItem(persistKey, buf)
      } catch {
        /* 存储满/隐私模式：静默忽略 */
      }
    }, 500)
  }, [persistKey])

  const appendHistory = useCallback((chunk: string) => {
    if (!persistKey) return
    historyRef.current += chunk
    persistHistory()
  }, [persistKey, persistHistory])

  useEffect(() => { onCWDChangeRef.current = onCWDChange }, [onCWDChange])
  useEffect(() => { themeModeRef.current = themeMode }, [themeMode])

  // Keep xterm on the classic dark palette regardless of global data-theme
  useEffect(() => {
    const mode: 'dark' | 'light' = 'dark'
    themeModeRef.current = mode
    setThemeMode(mode)
    if (xtermRef.current) xtermRef.current.options.theme = XTERM_THEMES[mode]
  }, [followTheme])

  // Expose sendText so the file browser can drive the shell (e.g. cd into a dir)
  useImperativeHandle(ref, () => ({
    sendText: (text: string) => {
      if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
        wsRef.current.send(text)
      }
    },
  }), [])

  const initTerminal = useCallback(() => {
    if (!terminalRef.current || xtermRef.current) return

    const terminal = new XTerm({
      theme: XTERM_THEMES[themeModeRef.current],
      fontFamily: 'Consolas, "Courier New", monospace',
      fontSize: 14,
      lineHeight: 1.2,
      // 光标：保持标准 1s 闪烁（xterm 内部是 `animation: blink 1s step-end infinite`）。
      // 注意：不要在全局 CSS 里用 `* { animation-duration: 0.01ms }` 去"减少动效"——
      // 那会让这个无限动画变成每秒循环十万次（用户实测"光标闪这么快"），改法见 index.css。
      cursorBlink: true,
      cursorStyle: 'block',
      // 失去焦点时用空心光标，避免多个终端同时闪烁（也更省 repaint）
      cursorInactiveStyle: 'outline',
      scrollback: 10000,
      allowProposedApi: true,
      // Linux shell 输出为 LF（\n），convertEol 让 LF 同时回车，避免每行输出阶梯状错位
      convertEol: true,
    })

    const fitAddon = new FitAddon()
    terminal.loadAddon(fitAddon)
    xtermRef.current = terminal
    fitAddonRef.current = fitAddon

    terminal.open(terminalRef.current)
    setTimeout(() => { fitAddon.fit(); terminal.focus() }, 0)

    // issue #24：复制/粘贴/全选快捷键（xterm 默认把 Ctrl+C 当输入发给远端，有选区也复制不了）。
    terminal.attachCustomKeyEventHandler((e) => {
      if (e.type !== 'keydown') return true
      const mod = e.ctrlKey || e.metaKey
      // Ctrl+Shift+C / Ctrl+Insert → 复制选区（无选区时不发送控制字符）
      if ((mod && e.shiftKey && e.code === 'KeyC') || (e.ctrlKey && e.code === 'Insert')) {
        const sel = terminal.getSelection()
        if (sel) void copyTextToClipboard(sel).then((ok) => { if (ok) terminal.clearSelection() })
        return false
      }
      // Ctrl+Shift+A → 全选（Ctrl+A 仍留给远端 shell 行首语义）
      if (mod && e.shiftKey && e.code === 'KeyA') {
        terminal.selectAll()
        return false
      }
      // Ctrl+Shift+V / Shift+Insert：放行给 xterm 自带的粘贴处理（http 非安全上下文也可用）
      if ((mod && e.shiftKey && e.code === 'KeyV') || (e.shiftKey && e.code === 'Insert')) {
        return true
      }
      return true
    })
    terminal.onSelectionChange(() => setHasSelection(terminal.hasSelection()))

    terminal.writeln('\x1b[36m═══════════════════════════════════════\x1b[0m')
    terminal.writeln('\x1b[36m  ToShell Interactive Terminal\x1b[0m')
    terminal.writeln('\x1b[36m  点击"连接"按钮开始会话\x1b[0m')
    terminal.writeln('\x1b[36m═══════════════════════════════════════\x1b[0m')
    terminal.writeln('')

    // 恢复上次的输出历史（v1.5.1 #21-3）：先写历史再接续新输出，
    // 让"切菜单/刷新后仍能看到上次的回显"成立。
    if (persistKey) {
      try {
        const saved = localStorage.getItem(persistKey)
        if (saved) {
          historyRef.current = saved
          terminal.write('\r\n[90m[已恢复上次输出历史，点“清空”可删除][0m\r\n')
          terminal.write(saved)
        }
      } catch { /* ignore */ }
    }

    // Buffer for accumulating the current command line（仅 local-echo 模式使用）
    let inputBuf = ''

    terminal.onData((data) => {
      if (!connectedRef.current || !wsRef.current || wsRef.current.readyState !== WebSocket.OPEN) return

      // issue #24：远端回显模式（Linux/macOS PTY）——远端 shell 自己回显、自己处理行编辑/
      // 历史命令/方向键，这里必须**原样透传**。旧实现本地回显 + 按行缓存 + Enter 时补 '\r\n'，
      // 导致：命令被打印两遍、多一次回车、方向键/历史命令错乱、每个按键都要等一次往返。
      if (shellModeRef.current === 'remote-echo') {
        wsRef.current.send(data)
        return
      }

      // local-echo 模式（Windows cmd.exe 管道）：cmd 不回显也没有行编辑，继续本地行编辑。
      const code = data.charCodeAt(0)

      // Multi-byte escape sequences (arrows, home, end, etc.) — pass through raw
      if (code === 0x1b && data.length > 1) {
        wsRef.current.send(data)
        return
      }

      if (code === 13) {
        // Enter — send buffered command
        terminal.write('\r\n')
        wsRef.current.send(inputBuf + '\r\n')
        inputBuf = ''
      } else if (code === 127 || code === 8) {
        // Backspace
        if (inputBuf.length > 0) {
          inputBuf = inputBuf.slice(0, -1)
          terminal.write('\b \b')
        }
      } else if (code === 3) {
        // Ctrl+C — clear buffer, send interrupt
        terminal.write('^C\r\n')
        inputBuf = ''
        wsRef.current.send('\x03')
      } else if (code >= 32 && code < 127) {
        // Printable ASCII — echo locally + buffer
        inputBuf += data
        terminal.write(data)
      }
      // Other control chars: ignore (don't send, don't echo)
    })

    const handleResize = () => fitAddon.fit()
    window.addEventListener('resize', handleResize)
    return () => {
      window.removeEventListener('resize', handleResize)
      if (wsRef.current) { wsRef.current.close(); wsRef.current = null }
    }
  }, [])

  useEffect(() => { initTerminal() }, [initTerminal])

  const connect = useCallback(() => {
    if (!xtermRef.current) return
    setConnecting(true)
    setHint('')
    shellModeRef.current = 'remote-echo'

    const token = localStorage.getItem('toshell-token')
    const fullUrl = wsPath.startsWith('ws')
      ? wsPath + `?token=${encodeURIComponent(token || '')}`
      : `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}${wsPath}?token=${encodeURIComponent(token || '')}`

    const ws = new WebSocket(fullUrl)
    wsRef.current = ws

    ws.onopen = () => {
      setConnected(true)
      connectedRef.current = true
      setConnecting(false)
      xtermRef.current?.focus()
      onConnectionChange?.(true)
    }
    ws.onmessage = (event) => {
      let data: string = typeof event.data === 'string' ? event.data : ''
      // CWD marker message from server: \x00CWD\x00<dir> — route to onCWDChange
      if (data.startsWith('\x00CWD\x00')) {
        onCWDChangeRef.current?.(data.slice(5))
        return
      }
      // issue #24：服务端提示走控制帧 → 渲染成横幅，不再混进终端输出流
      if (data.startsWith('\x00HINT\x00')) {
        setHint(data.slice(6))
        return
      }
      // issue #24：服务端告知本会话的回显模式（remote-echo / local-echo）
      if (data.startsWith('\x00MODE\x00')) {
        shellModeRef.current = data.slice(6) === 'local-echo' ? 'local-echo' : 'remote-echo'
        return
      }
      // 收到真实输出 → 收起尚未关闭的提示横幅
      setHint((prev) => (prev ? '' : prev))
      data = data.replace(/\x1b\]0;[^\x07\x1b]*(?:\x07|\x1b\\)/g, '')
      xtermRef.current?.write(data)
      appendHistory(data)
    }
    ws.onerror = () => {
      xtermRef.current?.writeln('\x1b[31m[ 连接错误 ]\x1b[0m')
      setConnected(false); connectedRef.current = false; setConnecting(false)
      onConnectionChange?.(false)
    }
    ws.onclose = (event) => {
      xtermRef.current?.writeln(`\r\n\x1b[33m[ 断开: code=${event.code} ]\x1b[0m`)
      setConnected(false); connectedRef.current = false; setConnecting(false)
      onConnectionChange?.(false)
    }
  }, [wsPath, onConnectionChange, appendHistory])

  const disconnect = useCallback(() => {
    if (wsRef.current) { wsRef.current.close(); wsRef.current = null }
    setConnected(false); connectedRef.current = false
    onConnectionChange?.(false)
  }, [onConnectionChange])

  const clear = () => {
    xtermRef.current?.clear()
    historyRef.current = ''
    if (persistKey) {
      try { localStorage.removeItem(persistKey) } catch { /* ignore */ }
    }
  }
  const copySelection = useCallback(() => {
    const sel = xtermRef.current?.getSelection() || ''
    if (!sel) return
    void copyTextToClipboard(sel).then((ok) => { if (ok) xtermRef.current?.clearSelection() })
  }, [])
  const exportHistory = useCallback(() => {
    const text = stripAnsi(historyRef.current || '')
    if (!text) return
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `terminal-${sessionId || 'session'}-${new Date().toISOString().replace(/[:.]/g, '-')}.log`
    document.body.appendChild(a)
    a.click()
    a.remove()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }, [sessionId])
  const toggleMaximize = () => setMaximized((v) => !v)

  // 状态栏标题：titleHighlight 指定的片段（如主机名）单独高亮着色
  const renderTitle = () => {
    if (!title) return 'Terminal'
    if (!titleHighlight || !title.includes(titleHighlight)) return title
    const idx = title.indexOf(titleHighlight)
    return (
      <>
        {title.slice(0, idx)}
        <span className="terminal-title-highlight">{titleHighlight}</span>
        {title.slice(idx + titleHighlight.length)}
      </>
    )
  }

  useEffect(() => {
    if (autoConnect) connect()
    return () => { if (wsRef.current) { wsRef.current.close(); wsRef.current = null } }
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  // Re-fit terminal when maximized toggles
  useEffect(() => {
    if (fitAddonRef.current) {
      setTimeout(() => fitAddonRef.current!.fit(), 50)
    }
  }, [maximized])

  return (
    <div className={`terminal-component ${maximized ? 'terminal-maximized' : ''} ${followTheme ? (themeMode === 'light' ? 'terminal-light' : 'terminal-dark') : ''}`}>
      {/* Status Bar */}
      <div className="terminal-status-bar">
        <span className="terminal-title">{renderTitle()}</span>
        <div className="terminal-actions">
          <span className={`terminal-status ${connected ? 'connected' : 'disconnected'}`}>
            {connecting ? (
              <><Loader2 size={14} className="spin" /> 连接中</>
            ) : connected ? (
              <><Wifi size={14} /> 已连接</>
            ) : (
              <><WifiOff size={14} /> 断开</>
            )}
          </span>
          {!connected ? (
            <button className="term-btn connect-btn" onClick={connect} disabled={connecting}>
              {connecting ? '连接中...' : '连接'}
            </button>
          ) : (
            <button className="term-btn disconnect-btn" onClick={disconnect}>断开</button>
          )}
          {hasSelection && (
            <button className="term-btn" onClick={copySelection} title="复制选中文本 (Ctrl+Shift+C / Ctrl+Insert)">
              <Copy size={14} />
            </button>
          )}
          <button className="term-btn" onClick={exportHistory} title="导出终端历史">
            <Download size={14} />
          </button>
          <button className="term-btn" onClick={clear} title="清屏">
            <Trash2 size={14} />
          </button>
          {showNewTab && sessionId && (
            <button className="term-btn" onClick={() => window.open(`/shell/${sessionId}`, '_blank')} title="在新标签页打开">
              <ExternalLink size={14} />
            </button>
          )}
          <button className="term-btn" onClick={toggleMaximize} title={maximized ? '还原' : '最大化'}>
            {maximized ? <Minimize2 size={14} /> : <Maximize2 size={14} />}
          </button>
        </div>
      </div>

      {/* issue #24：服务端提示横幅（不再写进终端输出，也不进入历史） */}
      {hint && (
        <div className="terminal-hint" role="status">
          <span>{hint}</span>
          <button className="terminal-hint-close" onClick={() => setHint('')} title="关闭提示">×</button>
        </div>
      )}

      {/* Terminal Container */}
      <div className="terminal-container" ref={terminalRef} />
    </div>
  )
})

// Styles in ./Terminal.css - import in your entry point or component usage
