// Screen previews for connection cards. After a session is confirmed, the
// view's current picture is captured (5 s after connecting, then every
// 2 minutes while visible, and once more when the session ends), shrunk to
// a small WebP and stored, encrypted, on the server.
import type { Terminal } from '@xterm/xterm'
import { getCsrf } from '../lib/api'
import { appStore } from '../App'
import type { SessionController } from './controller'

const MAX_W = 640
const MAX_H = 400

function scaleDown(src: HTMLCanvasElement): HTMLCanvasElement {
  const r = Math.min(1, MAX_W / src.width, MAX_H / src.height)
  const c = document.createElement('canvas')
  c.width = Math.max(1, Math.round(src.width * r))
  c.height = Math.max(1, Math.round(src.height * r))
  const ctx = c.getContext('2d')!
  ctx.imageSmoothingQuality = 'high'
  ctx.drawImage(src, 0, 0, c.width, c.height)
  return c
}

/** A tiny luminance sample: used to skip blank frames and unchanged screens. */
function sample(c: HTMLCanvasElement): number[] {
  const s = document.createElement('canvas')
  s.width = 24; s.height = 15
  const ctx = s.getContext('2d', { willReadFrequently: true })!
  ctx.drawImage(c, 0, 0, s.width, s.height)
  const d = ctx.getImageData(0, 0, s.width, s.height).data
  const out: number[] = []
  for (let i = 0; i < d.length; i += 4) out.push(Math.round(0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2]))
  return out
}

function isBlank(lum: number[]): boolean {
  const mean = lum.reduce((a, b) => a + b, 0) / lum.length
  const sd = Math.sqrt(lum.reduce((a, b) => a + (b - mean) ** 2, 0) / lum.length)
  return sd < 3 // a single flat colour: black screen, not painted yet
}

function encode(c: HTMLCanvasElement): Promise<Blob | null> {
  return new Promise((resolve) => {
    c.toBlob((b) => {
      if (b && b.type === 'image/webp') return resolve(b)
      c.toBlob((j) => resolve(j), 'image/jpeg', 0.8) // browsers that cannot encode WebP
    }, 'image/webp', 0.78)
  })
}

export function startPreviewCapture(ctrl: SessionController, grab: () => HTMLCanvasElement | null, opts: { skipBlankCheck?: boolean } = {}) {
  let timer = 0
  let interval = 0
  let lastSig = ''
  let wasConnected = false
  let busy = false

  const capture = async () => {
    if (busy || !appStore.get().user?.previews_enabled) return
    busy = true
    try {
      const src = grab()
      if (!src || !src.width || !src.height) return
      const small = scaleDown(src)
      const lum = sample(small)
      if (!opts.skipBlankCheck && isBlank(lum)) return
      const sig = lum.map((v) => v >> 3).join(',')
      if (sig === lastSig) return // screen has not changed
      const blob = await encode(small)
      if (!blob || blob.size > 290 * 1024) return
      const res = await fetch(`/api/connections/${ctrl.conn.id}/preview`, {
        method: 'PUT', credentials: 'same-origin', body: blob,
        headers: { 'Content-Type': blob.type, 'X-CSRF-Token': getCsrf() },
      })
      if (!res.ok) return
      lastSig = sig
      const { preview_at } = await res.json()
      appStore.set((s) => ({ ...s, connections: s.connections.map((c) => (c.id === ctrl.conn.id ? { ...c, preview_at } : c)) }))
    } catch { /* previews are best-effort */ } finally { busy = false }
  }

  const onState = () => {
    const connected = ctrl.state.stage === 'connected'
    if (connected && !wasConnected) {
      clearTimeout(timer)
      timer = window.setTimeout(capture, 5000) // let the desktop finish painting
      clearInterval(interval)
      interval = window.setInterval(() => { if (document.visibilityState === 'visible') void capture() }, 120000)
    } else if (!connected && wasConnected) {
      clearTimeout(timer)
      clearInterval(interval)
      void capture() // the last thing that was on screen
    }
    wasConnected = connected
  }
  const unsubscribe = ctrl.subscribe(onState)
  onState()
  return () => { unsubscribe(); clearTimeout(timer); clearInterval(interval) }
}

// ---------- terminal snapshot ----------

export interface TermTheme { background: string; foreground: string; ansi: string[] }

function paletteColor(i: number, t: TermTheme): string {
  if (i < 16) return t.ansi[i]
  if (i < 232) {
    const n = i - 16
    const lvl = (v: number) => (v === 0 ? 0 : 55 + v * 40)
    return `rgb(${lvl(Math.floor(n / 36))},${lvl(Math.floor(n / 6) % 6)},${lvl(n % 6)})`
  }
  const g = 8 + (i - 232) * 10
  return `rgb(${g},${g},${g})`
}

/**
 * Draws the part of the terminal that has text on it (the last few lines
 * with content, cropped to the used width), so the card shows readable
 * text rather than a whole wide screen shrunk to nothing.
 */
export function renderTerminal(term: Terminal, t: TermTheme): HTMLCanvasElement | null {
  const buf = term.buffer.active
  const MAX_ROWS = 14, MIN_COLS = 56, MAX_COLS = 100
  // Find the used region of the visible screen.
  let lastRow = -1, usedCols = 0
  for (let y = 0; y < term.rows; y++) {
    const text = buf.getLine(buf.viewportY + y)?.translateToString(true) ?? ''
    if (text.trim()) { lastRow = y; usedCols = Math.max(usedCols, text.length) }
  }
  if (lastRow < 0) return null
  const firstRow = Math.max(0, lastRow - MAX_ROWS + 1)
  const cols = Math.min(term.cols, MAX_COLS, Math.max(MIN_COLS, usedCols + 2))
  const rows = Math.max(8, lastRow - firstRow + 1)

  const fs = 14
  const lh = Math.round(fs * 1.35)
  const pad = 16
  const c = document.createElement('canvas')
  const ctx = c.getContext('2d')!
  const family = '"JetBrains Mono Variable", ui-monospace, monospace'
  ctx.font = `${fs}px ${family}`
  const cw = ctx.measureText('M').width
  c.width = Math.ceil(cols * cw + pad * 2)
  c.height = rows * lh + pad * 2
  ctx.fillStyle = t.background
  ctx.fillRect(0, 0, c.width, c.height)
  ctx.textBaseline = 'middle'
  const cell = buf.getNullCell()
  for (let y = 0; y < rows; y++) {
    const line = buf.getLine(buf.viewportY + firstRow + y)
    if (!line) continue
    for (let x = 0; x < cols; x++) {
      if (!line.getCell(x, cell)) continue
      const w = cell.getWidth()
      if (w === 0) continue
      const fg = cell.isFgRGB() ? '#' + cell.getFgColor().toString(16).padStart(6, '0') : cell.isFgPalette() ? paletteColor(cell.getFgColor(), t) : t.foreground
      const bg = cell.isBgRGB() ? '#' + cell.getBgColor().toString(16).padStart(6, '0') : cell.isBgPalette() ? paletteColor(cell.getBgColor(), t) : ''
      const [f, b] = cell.isInverse() ? [bg || t.background, fg] : [fg, bg]
      const px = pad + x * cw, py = pad + y * lh
      if (b) { ctx.fillStyle = b; ctx.fillRect(px, py, cw * w, lh) }
      const ch = cell.getChars()
      if (ch && ch !== ' ') {
        ctx.font = `${cell.isBold() ? 'bold ' : ''}${fs}px ${family}`
        ctx.globalAlpha = cell.isDim() ? 0.6 : 1
        ctx.fillStyle = f
        ctx.fillText(ch, px, py + lh / 2)
        ctx.globalAlpha = 1
      }
    }
  }
  return c
}
