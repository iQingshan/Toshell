// 轻量、安全的 Markdown → HTML 渲染器（用于 AI 副驾驶消息展示）。
// 先对原文做 HTML 转义，再只把"受控"的 markdown 标记转成 html，杜绝原始 HTML 注入（XSS）。

function esc(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function inline(s: string): string {
  return s
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/\*(.+?)\*/g, '<em>$1</em>')
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\[(.+?)\]\((https?:\/\/[^)\s]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>')
}

function table(rows: string[]): string {
  // 去掉表头分隔行（|---|---|）
  const body = rows.filter((r, idx) => !(idx === 1 && /^\s*\|[\s:-]+\|/.test(r)))
  const tr = body
    .map((r) => {
      const cells = r.trim().replace(/^\||\|$/g, '').split('|').map((c) => inline(c.trim()))
      return `<tr>${cells.map((c) => `<td>${c}</td>`).join('')}</tr>`
    })
    .join('')
  return `<table>${tr}</table>`
}

/**
 * markdown 渲染缓存（v1.5.0 前端卡顿优化）。
 *
 * 为什么：Copilot 每次重渲染（输入框打字、2s 轮询刷新 acts、流式增量）都会把**所有**
 * 历史消息重新跑一遍 markdown 解析 + 正则替换；长对话 + 长回答时这是主要卡顿来源。
 * 这里用一个小 LRU（按内容字符串做键）把结果缓存起来：内容没变就直接命中。
 *
 * 注意：缓存只对"已定稿"的内容有意义；流式中的消息内容每批都变，命中率天然低，
 * 但那部分由 60ms 节流控制频率，不会打满 CPU。
 */
const MD_CACHE_MAX = 80
const mdCache = new Map<string, string>()

export function markdownCached(src: string): string {
  const hit = mdCache.get(src)
  if (hit !== undefined) {
    // LRU：命中后挪到队尾
    mdCache.delete(src)
    mdCache.set(src, hit)
    return hit
  }
  const out = markdown(src)
  mdCache.set(src, out)
  if (mdCache.size > MD_CACHE_MAX) {
    const oldest = mdCache.keys().next().value
    if (oldest !== undefined) mdCache.delete(oldest)
  }
  return out
}

export function markdown(src: string): string {
  if (!src) return ''
  try {
    const lines = esc(src).split('\n')
    let html = ''
    let inUl = false
    let inOl = false
    let inCode = false
    let codeBuf: string[] = []

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    if (line.startsWith('```')) {
      if (inCode) {
        html += `<pre><code>${codeBuf.join('\n')}</code></pre>`
        codeBuf = []
        inCode = false
      } else {
        inCode = true
      }
      continue
    }
    if (inCode) {
      codeBuf.push(line)
      continue
    }

    const h = line.match(/^(#{1,4})\s(.*)$/)
    if (h) {
      html += `<h${h[1].length + 2}>${inline(h[2])}</h${h[1].length + 2}>`
      continue
    }

    if (line.trimStart().startsWith('|')) {
      const tbl: string[] = []
      let j = i
      while (j < lines.length && lines[j].trimStart().startsWith('|')) {
        tbl.push(lines[j])
        j++
      }
      html += table(tbl)
      i = j - 1
      continue
    }

    if (/^\s*[-*]\s/.test(line)) {
      if (!inUl) {
        html += '<ul>'
        inUl = true
      }
      html += `<li>${inline(line.replace(/^\s*[-*]\s/, ''))}</li>`
      continue
    } else if (inUl) {
      html += '</ul>'
      inUl = false
    }

    if (/^\s*\d+[.)]\s/.test(line)) {
      if (!inOl) {
        html += '<ol>'
        inOl = true
      }
      html += `<li>${inline(line.replace(/^\s*\d+[.)]\s/, ''))}</li>`
      continue
    } else if (inOl) {
      html += '</ol>'
      inOl = false
    }

    if (line.trim() === '') {
      html += '<br/>'
      continue
    }
    html += `<p>${inline(line)}</p>`
  }

  if (inUl) html += '</ul>'
  if (inOl) html += '</ol>'
  if (inCode) html += `<pre><code>${codeBuf.join('\n')}</code></pre>`
  return html
  } catch {
    // 任何解析异常都回退为转义后的原文，绝不让页面白屏
    return esc(src)
  }
}
