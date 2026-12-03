// SSH terminal: xterm.js rendering, bytes carried over the session transport.
import { forwardRef, useEffect, useImperativeHandle, useRef, useState } from 'react'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import type { SessionController } from './controller'
import { Button, Modal, Textarea, toast } from '../components/ui'
import { copyText, hasClipboardApi, readText } from '../lib/clipboard'
import { renderTerminal, startPreviewCapture } from './preview'

export interface TerminalHandle { copy(): void; paste(): void | Promise<void>; fontSize(delta: number): void; focus(): void; refit(): void }

const enc = new TextEncoder()
const dec = new TextDecoder()
const isMac = /Mac|iPhone|iPad/.test(navigator.platform)
const MAX_OSC52 = 1 << 20 // 1 MiB of base64

// Decodes an OSC 52 payload ("<targets>;<base64>"). Returns null for queries ("?")
// and malformed data; the remote side is never allowed to read the local clipboard.
function decodeOsc52(data: string): string | null {
  const i = data.indexOf(';')
  const b64 = i >= 0 ? data.slice(i + 1) : data
  if (!b64 || b64 === '?' || b64.length > MAX_OSC52) return null
  try {
    const bin = atob(b64)
    const bytes = new Uint8Array(bin.length)
    for (let k = 0; k < bin.length; k++) bytes[k] = bin.charCodeAt(k)
    return dec.decode(bytes)
  } catch { return null }
}

const theme = {
  background: '#0d0e12', foreground: '#e6e7eb', cursor: '#a5a0ff', cursorAccent: '#0d0e12', selectionBackground: '#4f46e566',
  black: '#1c1e24', red: '#f2777a', green: '#5fd38d', yellow: '#f5c66b', blue: '#7aa7ff', magenta: '#c49bff', cyan: '#5fd7e0', white: '#d7d9df',
  brightBlack: '#5c6070', brightRed: '#ff8f92', brightGreen: '#7ee6a6', brightYellow: '#ffd78a', brightBlue: '#9cc0ff', brightMagenta: '#d7b8ff', brightCyan: '#86e8ef', brightWhite: '#ffffff',
}

export const TerminalView = forwardRef<TerminalHandle, { ctrl: SessionController; active: boolean }>(function TerminalView({ ctrl, active }, ref) {
  const host = useRef<HTMLDivElement>(null)
  const term = useRef<Terminal>()
  const fit = useRef<FitAddon>()
  // Last text a TUI (Claude Code, vim, tmux...) put on the clipboard via OSC 52. Those
  // apps draw their own highlight while mouse tracking is on, so xterm has no selection.
  const appClip = useRef('')
  const [pasteOpen, setPasteOpen] = useState(false)
  // The dialog returns focus to whatever opened it (the toolbar button) when
  // it unmounts; move it back to the terminal after that, so typing and Enter
  // go to the remote shell.
  const refocusAfterDialog = () => setTimeout(() => term.current?.focus(), 50)

  // Copies the terminal selection, or else the last text the app copied via
  // OSC 52. Runs synchronously up to the clipboard call so the fallback still
  // has the user's gesture on HTTP pages.
  const copy = () => {
    const t = term.current
    const sel = t?.getSelection() || appClip.current
    if (!sel) {
      toast(`Select text first. In full-screen apps that use the mouse, hold ${isMac ? 'Option' : 'Shift'} while dragging.`, 'info')
      return
    }
    void copyText(sel).then((ok) => {
      if (ok) toast(sel.length > 60 ? `Copied ${sel.length.toLocaleString()} characters` : 'Copied to clipboard')
      else toast('The browser refused to copy. Use your browser\'s Copy command instead.', 'danger')
    })
    t?.focus()
  }
  // Toolbar paste: read the clipboard where the browser allows it; otherwise
  // (plain HTTP) open a box the user can paste into with Ctrl+V.
  const paste = async () => {
    const text = await readText()
    if (text) { term.current?.paste(text); term.current?.focus(); return }
    setPasteOpen(true)
  }

  useImperativeHandle(ref, () => ({
    copy, paste,
    fontSize(delta) {
      const t = term.current
      if (!t) return
      t.options.fontSize = Math.min(28, Math.max(9, (t.options.fontSize || 14) + delta))
      fit.current?.fit()
    },
    focus() { term.current?.focus() },
    refit() { try { fit.current?.fit() } catch { /* hidden */ } },
  }))

  useEffect(() => {
    const opts = ctrl.conn.options || {}
    const t = new Terminal({
      fontFamily: '"JetBrains Mono Variable", ui-monospace, SFMono-Regular, Menlo, monospace',
      fontSize: Number(opts.font_size) || 14, lineHeight: 1.15, cursorBlink: true, allowProposedApi: false,
      scrollback: Number(opts.scrollback) || 5000, theme, macOptionIsMeta: true, rightClickSelectsWord: true,
      // Option+drag (macOS) / Shift+drag (others) selects text even when the app has mouse tracking on.
      macOptionClickForcesSelection: true,
    })
    const f = new FitAddon()
    t.loadAddon(f)
    t.open(host.current!)
    term.current = t
    fit.current = f
    try { f.fit() } catch { /* not visible yet */ }

    // Clipboard shortcuts.
    //   Windows/Linux:  Ctrl+Shift+C or Ctrl+Insert copy; Ctrl+C copies when text is
    //                   selected (otherwise it is ^C, interrupt); Ctrl+V, Ctrl+Shift+V
    //                   and Shift+Insert paste.
    //   macOS:          Cmd+C / Cmd+V (handled natively by the browser and xterm).
    // Paste returns false WITHOUT preventDefault: the browser then fires its own
    // paste event, which xterm sends as a bracketed paste. That works on HTTP
    // pages and needs no permission, unlike navigator.clipboard.readText().
    t.attachCustomKeyEventHandler((e) => {
      if (isMac || e.altKey || e.metaKey) return true
      const k = e.code
      const isCopy = (e.ctrlKey && e.shiftKey && k === 'KeyC') || (e.ctrlKey && !e.shiftKey && k === 'Insert')
        || (e.ctrlKey && !e.shiftKey && k === 'KeyC' && t.hasSelection())
      const isPaste = (e.ctrlKey && k === 'KeyV') || (e.shiftKey && !e.ctrlKey && k === 'Insert')
      if (isCopy) {
        e.preventDefault() // also stops Ctrl+Shift+C opening the browser's inspector
        if (e.type === 'keydown') {
          const plainCtrlC = !e.shiftKey && k === 'KeyC'
          copy()
          if (plainCtrlC) t.clearSelection() // the next Ctrl+C interrupts again
        }
        return false
      }
      if (isPaste) return false
      return true
    })

    // OSC 52: lets the remote app set the clipboard (Claude Code, tmux set-clipboard, vim/neovim).
    // The remote side may only write the clipboard, never read it. Browsers
    // allow a write without a click only on HTTPS; on HTTP the text is kept and
    // Ctrl+Shift+C (or the toolbar Copy button) copies it.
    let lastNotice = 0
    const d0 = t.parser.registerOscHandler(52, (data) => {
      const text = decodeOsc52(data)
      if (!text) return true
      appClip.current = text
      const notify = (ok: boolean) => {
        if (Date.now() - lastNotice < 1500) return
        lastNotice = Date.now()
        if (ok) toast('Copied from the terminal app')
        else toast(`The terminal app copied text. Press ${isMac ? 'Cmd+C' : 'Ctrl+Shift+C'} to put it on your clipboard.`, 'info')
      }
      if (hasClipboardApi() && document.hasFocus()) void navigator.clipboard.writeText(text).then(() => notify(true), () => notify(false))
      else notify(false)
      return true
    })
    const d1 = t.onData((d) => ctrl.send(enc.encode(d)))
    const d2 = t.onBinary((d) => {
      const b = new Uint8Array(d.length)
      for (let i = 0; i < d.length; i++) b[i] = d.charCodeAt(i) & 0xff
      ctrl.send(b)
    })
    const d3 = t.onResize(({ cols, rows }) => ctrl.sendControl({ t: 'resize', cols, rows }))

    let resizeTimer = 0
    const ro = new ResizeObserver(() => {
      clearTimeout(resizeTimer)
      resizeTimer = window.setTimeout(() => { if (host.current?.offsetParent) try { f.fit() } catch { /* ignore */ } }, 60)
    })
    ro.observe(host.current!)

    const unbind = ctrl.bind({
      openParams() {
        const dims = f.proposeDimensions()
        return { cols: dims?.cols || 80, rows: dims?.rows || 24 }
      },
      onData(data) { t.write(typeof data === 'string' ? data : data) },
      onNewSession() { t.reset() },
      onConnected(resumed) {
        if (resumed) t.reset() // the gateway replays recent output next
        try { f.fit() } catch { /* ignore */ }
        const dims = f.proposeDimensions()
        if (dims) ctrl.sendControl({ t: 'resize', cols: dims.cols, rows: dims.rows })
        t.focus()
      },
    })
    const ansi = [theme.black, theme.red, theme.green, theme.yellow, theme.blue, theme.magenta, theme.cyan, theme.white,
      theme.brightBlack, theme.brightRed, theme.brightGreen, theme.brightYellow, theme.brightBlue, theme.brightMagenta, theme.brightCyan, theme.brightWhite]
    const stopPreview = startPreviewCapture(ctrl, () => renderTerminal(t, { background: theme.background, foreground: theme.foreground, ansi }), { skipBlankCheck: true })
    return () => { stopPreview(); unbind(); ro.disconnect(); d0.dispose(); d1.dispose(); d2.dispose(); d3.dispose(); t.dispose() }
  }, [ctrl])

  useEffect(() => {
    if (active) requestAnimationFrame(() => { try { fit.current?.fit() } catch { /* ignore */ } term.current?.focus() })
  }, [active])

  return (<>
    <div ref={host} className="xterm-host h-full w-full bg-[#0d0e12]" />
    {pasteOpen && <PasteDialog onClose={() => { setPasteOpen(false); refocusAfterDialog() }}
      onSend={(text) => { term.current?.paste(text); setPasteOpen(false); refocusAfterDialog() }} />}
  </>)
})

/** Fallback for pages where the browser will not let us read the clipboard. */
function PasteDialog({ onSend, onClose }: { onSend: (text: string) => void; onClose: () => void }) {
  const [text, setText] = useState('')
  return (
    <Modal open onClose={onClose} title="Paste into the terminal" width="max-w-lg"
      description={<>Press <b>{isMac ? 'Cmd' : 'Ctrl'}+V</b> in the box, then send. (Tip: {isMac ? 'Cmd' : 'Ctrl'}+V also works directly in the terminal.)</>}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" disabled={!text} onClick={() => onSend(text)}>Send to terminal</Button></>}>
      <Textarea rows={6} value={text} onChange={(e) => setText(e.target.value)} className="font-mono text-xs" spellCheck={false}
        onKeyDown={(e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey) && text) { e.preventDefault(); onSend(text) } }} />
    </Modal>
  )
}
