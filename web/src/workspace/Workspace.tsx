// The remote workspace: session tabs, a compact toolbar and the viewport.
// Navigation chrome stays out of the remote display; leaving the workspace
// keeps every session running.
import { lazy, Suspense, useEffect, useRef, useState, useSyncExternalStore } from 'react'
import {
  AlertTriangle, ArrowLeft, Check, ChevronDown, ClipboardCopy, ClipboardPaste, Clipboard, Copy, Keyboard, Loader2, Maximize2,
  Minimize2, Minus, Plus, Power, RefreshCw, Scaling, ShieldAlert, ShieldQuestion, Wifi, WifiOff, X, Pencil,
} from 'lucide-react'
import { Alert, Button, cx, Input, Menu, MenuItem, ProtocolIcon, Spinner, Textarea, toast } from '../components/ui'
import { copyText, readText } from '../lib/clipboard'
import { explain } from '../lib/errors'
import { duration } from '../lib/format'
import { SETUP_STAGES, type ControllerState, type SessionController } from './controller'
import { activateTab, closeTab, showWorkspace, useTabs, type Tab } from './tabs'
import { appStore } from '../App'
import type { TerminalHandle } from './TerminalView'
import type { GuacHandle, ScaleMode } from './GuacView'

const TerminalView = lazy(() => import('./TerminalView').then((m) => ({ default: m.TerminalView })))
const GuacView = lazy(() => import('./GuacView').then((m) => ({ default: m.GuacView })))

export const useCtrl = (c: SessionController) => useSyncExternalStore(c.subscribe, c.getState, c.getState)

function useNow(active: boolean, ms = 500) {
  const [, tick] = useState(0)
  useEffect(() => {
    if (!active) return
    const t = setInterval(() => tick((n) => n + 1), ms)
    return () => clearInterval(t)
  }, [active, ms])
  return Date.now()
}

function tabTone(s: ControllerState) {
  if (s.stage === 'connected') return 'bg-ok'
  if (s.stage === 'failed') return 'bg-danger'
  if (s.stage === 'disconnected') return 'bg-faint'
  return 'bg-warn animate-pulse'
}

function TabButton({ tab, active }: { tab: Tab; active: boolean }) {
  const s = useCtrl(tab.ctrl)
  return (
    <div role="tab" aria-selected={active} onClick={() => activateTab(tab.key)} title={`${tab.ctrl.conn.name} - ${s.stage}`}
      className={cx('group flex h-8 min-w-0 max-w-[200px] cursor-pointer items-center gap-2 rounded-lg pl-2.5 pr-1 text-[13px] transition-colors',
        active ? 'bg-surface text-fg shadow-card' : 'text-muted hover:bg-surface/60 hover:text-fg')}>
      <span className={cx('h-1.5 w-1.5 shrink-0 rounded-full', tabTone(s))} />
      <span className="truncate font-medium">{tab.ctrl.conn.name}</span>
      <button className="ml-auto flex h-5 w-5 shrink-0 items-center justify-center rounded text-faint hover:bg-raised hover:text-fg"
        aria-label={`Close ${tab.ctrl.conn.name}`}
        onClick={(e) => { e.stopPropagation(); closeTab(tab.key) }}><X className="h-3.5 w-3.5" /></button>
    </div>
  )
}

export function Workspace({ onEdit }: { onEdit: (connectionId: number) => void }) {
  const { tabs, active, visible } = useTabs()
  const root = useRef<HTMLDivElement>(null)
  const [fullscreen, setFullscreen] = useState(false)

  useEffect(() => {
    const onFs = () => {
      const on = document.fullscreenElement === root.current
      setFullscreen(on)
      // Where supported, let Esc / Alt+Tab / the Windows key reach the remote desktop.
      const kb = (navigator as any).keyboard
      if (on) kb?.lock?.().catch(() => {})
      else kb?.unlock?.()
    }
    document.addEventListener('fullscreenchange', onFs)
    return () => document.removeEventListener('fullscreenchange', onFs)
  }, [])

  const toggleFullscreen = () => {
    if (document.fullscreenElement) void document.exitFullscreen()
    else root.current?.requestFullscreen().catch(() => toast('Full screen is not available in this browser.', 'danger'))
  }

  if (!tabs.length) return null
  return (
    <div ref={root} className={cx('fixed inset-0 z-30 flex flex-col bg-raised', !visible && 'hidden')}>
      {tabs.map((t) => (
        <SessionPane key={t.key} tab={t} active={visible && t.key === active} shown={t.key === active} tabs={tabs}
          fullscreen={fullscreen} onFullscreen={toggleFullscreen} onEdit={onEdit} />
      ))}
    </div>
  )
}

function SessionPane({ tab, active, shown, tabs, fullscreen, onFullscreen, onEdit }: {
  tab: Tab; active: boolean; shown: boolean; tabs: Tab[]; fullscreen: boolean; onFullscreen: () => void; onEdit: (id: number) => void
}) {
  const ctrl = tab.ctrl
  const s = useCtrl(ctrl)
  const isSSH = ctrl.conn.protocol === 'ssh'
  const term = useRef<TerminalHandle>(null)
  const guac = useRef<GuacHandle>(null)
  const [scale, setScale] = useState<ScaleMode>('fit')
  const [clipOpen, setClipOpen] = useState(false)
  const [remoteClip, setRemoteClip] = useState('')
  const [restored, setRestored] = useState(false)
  const connected = s.stage === 'connected'

  // The server stamps "last connected" when a session is confirmed; mirror it
  // so the card does not say "Never connected" during a live session.
  useEffect(() => {
    if (!s.connectedAt) return
    const at = Math.floor(s.connectedAt / 1000)
    appStore.set((st) => ({ ...st, connections: st.connections.map((c) => (c.id === ctrl.conn.id ? { ...c, last_connected_at: at } : c)) }))
  }, [s.connectedAt, ctrl])

  useEffect(() => {
    if (!s.resumedAt) return
    setRestored(true)
    const t = setTimeout(() => setRestored(false), 5000)
    return () => clearTimeout(t)
  }, [s.resumedAt])

  const refocus = () => (isSSH ? term.current?.focus() : guac.current?.focus())

  return (
    <div className={cx('flex min-h-0 flex-1 flex-col', !shown && 'hidden')}>
      {/* Tab strip + toolbar: one compact row */}
      <div className={cx('flex h-11 shrink-0 items-center gap-1.5 border-b border-line bg-raised px-2', fullscreen && 'h-9')}>
        <Button variant="ghost" size="icon-sm" title="Back to RemoteDesk (sessions keep running)" onClick={() => { if (document.fullscreenElement) void document.exitFullscreen(); showWorkspace(false) }}>
          <ArrowLeft className="h-4 w-4" />
        </Button>
        <div role="tablist" className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto scroll-thin">
          {tabs.map((t) => <TabButton key={t.key} tab={t} active={t.key === tab.key} />)}
        </div>

        <div className="flex shrink-0 items-center gap-0.5">
          <StatusPill s={s} />
          {connected && isSSH && (<>
            <Button variant="ghost" size="icon-sm" title="Copy selection (Ctrl+Shift+C, or Ctrl+C while text is selected). In apps that use the mouse, hold Shift while dragging." onClick={() => term.current?.copy()}><ClipboardCopy className="h-4 w-4" /></Button>
            <Button variant="ghost" size="icon-sm" title="Paste (Ctrl+V, Ctrl+Shift+V or Shift+Insert)" onClick={() => term.current?.paste()}><ClipboardPaste className="h-4 w-4" /></Button>
            <Button variant="ghost" size="icon-sm" title="Smaller text" onClick={() => term.current?.fontSize(-1)}><Minus className="h-4 w-4" /></Button>
            <Button variant="ghost" size="icon-sm" title="Larger text" onClick={() => term.current?.fontSize(1)}><Plus className="h-4 w-4" /></Button>
          </>)}
          {connected && !isSSH && (<>
            <Button variant="ghost" size="icon-sm" title={scale === 'fit' ? 'Showing: fit to window. Switch to actual size' : 'Showing: actual size. Switch to fit to window'}
              className={scale === 'actual' ? 'text-accent' : ''}
              onClick={() => { const m = scale === 'fit' ? 'actual' : 'fit'; setScale(m); guac.current?.setScale(m); refocus() }}>
              <Scaling className="h-4 w-4" />
            </Button>
            <Button variant="ghost" size="icon-sm" title="Clipboard" className={clipOpen ? 'text-accent' : ''} onClick={() => setClipOpen((v) => !v)}><Clipboard className="h-4 w-4" /></Button>
            <Menu trigger={(open) => <Button variant="ghost" size="icon-sm" title="Send key combination" onClick={open}><Keyboard className="h-4 w-4" /></Button>}>
              {(close) => (<>
                <MenuItem onClick={() => { guac.current?.sendKeys([0xffe3, 0xffe9, 0xffff]); close() }}>Ctrl + Alt + Del</MenuItem>
                <MenuItem onClick={() => { guac.current?.sendKeys([0xffeb]); close() }}>Windows key</MenuItem>
                <MenuItem onClick={() => { guac.current?.sendKeys([0xffe9, 0xff09]); close() }}>Alt + Tab</MenuItem>
                <MenuItem onClick={() => { guac.current?.sendKeys([0xffe9, 0xffc1]); close() }}>Alt + F4</MenuItem>
                <MenuItem onClick={() => { guac.current?.sendKeys([0xff1b]); close() }}>Esc</MenuItem>
                <MenuItem onClick={() => { guac.current?.sendKeys([0xff61]); close() }}>Print Screen</MenuItem>
              </>)}
            </Menu>
          </>)}
          <Button variant="ghost" size="icon-sm" title={fullscreen ? 'Exit full screen' : 'Full screen'} onClick={() => { onFullscreen(); setTimeout(refocus, 200) }}>
            {fullscreen ? <Minimize2 className="h-4 w-4" /> : <Maximize2 className="h-4 w-4" />}
          </Button>
          {(connected || s.stage === 'reconnecting') ? (
            <Button variant="ghost" size="icon-sm" title="Disconnect" className="hover:text-danger" onClick={() => ctrl.cancel()}><Power className="h-4 w-4" /></Button>
          ) : (s.stage === 'failed' || s.stage === 'disconnected') ? (
            <Button variant="ghost" size="icon-sm" title="Reconnect" onClick={() => void ctrl.connect()}><RefreshCw className="h-4 w-4" /></Button>
          ) : null}
        </div>
      </div>

      {/* Viewport */}
      <div className="relative min-h-0 flex-1 bg-black">
        <Suspense fallback={<div className="flex h-full items-center justify-center"><Spinner className="h-5 w-5" /></div>}>
          {isSSH
            ? <TerminalView ref={term} ctrl={ctrl} active={active && connected} />
            : <GuacView ref={guac} ctrl={ctrl} active={active && connected} onClipboard={setRemoteClip} />}
        </Suspense>

        {restored && connected && (
          <div className="pointer-events-none absolute left-1/2 top-3 -translate-x-1/2 animate-pop-in rounded-full border border-ok/30 bg-surface px-3 py-1.5 text-xs font-medium shadow-pop">
            <span className="inline-flex items-center gap-1.5 text-ok"><Wifi className="h-3.5 w-3.5" /> Connection restored. Your session was kept running.</span>
          </div>
        )}
        {clipOpen && connected && !isSSH && (
          <ClipboardPanel remote={remoteClip} onSend={(t) => { guac.current?.sendClipboard(t); toast('Sent to the remote clipboard') }} onClose={() => { setClipOpen(false); refocus() }} />
        )}
        {!connected && <ConnectOverlay ctrl={ctrl} s={s} onEdit={() => { showWorkspace(false); onEdit(ctrl.conn.id) }} onClose={() => closeTab(tab.key)} />}
      </div>
    </div>
  )
}

function StatusPill({ s }: { s: ControllerState }) {
  const now = useNow(s.stage === 'connected', 30000)
  const map: Record<string, [string, string]> = {
    connected: ['text-ok', 'Connected'], reconnecting: ['text-warn', 'Reconnecting'], failed: ['text-danger', 'Failed'], disconnected: ['text-muted', 'Disconnected'],
  }
  const [cls, label] = map[s.stage] || ['text-warn', 'Connecting']
  return (
    <span className={cx('mr-1 hidden items-center gap-1.5 rounded-md px-2 py-1 text-xs font-medium sm:inline-flex', cls)}
      title={s.stage === 'connected' ? `Connected for ${duration((now - s.connectedAt) / 1000)} via ${s.transport === 'http' ? 'HTTP fallback' : 'WebSocket'}` : undefined}>
      {s.stage === 'connected' ? <Wifi className="h-3.5 w-3.5" /> : s.stage === 'failed' || s.stage === 'disconnected' ? <WifiOff className="h-3.5 w-3.5" /> : <Loader2 className="h-3.5 w-3.5 animate-spin" />}
      {label}{s.stage === 'connected' && s.transport === 'http' ? ' (HTTP)' : ''}
    </span>
  )
}

function ClipboardPanel({ remote, onSend, onClose }: { remote: string; onSend: (t: string) => void; onClose: () => void }) {
  const [text, setText] = useState('')
  return (
    <div className="absolute right-3 top-3 z-10 w-80 animate-pop-in rounded-xl border border-line bg-surface p-3 shadow-pop">
      <div className="mb-2 flex items-center justify-between">
        <div className="text-[13px] font-semibold">Clipboard</div>
        <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="Close"><X className="h-4 w-4" /></Button>
      </div>
      <Textarea rows={3} value={text} onChange={(e) => setText(e.target.value)} placeholder="Text to send to the remote computer" className="text-[13px]" />
      <div className="mt-2 flex gap-2">
        <Button size="sm" variant="primary" disabled={!text} onClick={() => onSend(text)}>Send to remote</Button>
        <Button size="sm" onClick={async () => { const t = await readText(); if (t) setText(t); else toast('Click the box and press Ctrl+V to paste.', 'info') }}>Paste local</Button>
      </div>
      <div className="mt-3 border-t border-line pt-2.5">
        <div className="mb-1 flex items-center justify-between text-xs text-muted">
          <span>Last copied on the remote computer</span>
          {remote && <button className="inline-flex items-center gap-1 text-accent hover:underline" onClick={() => void copyText(remote).then((ok) => toast(ok ? 'Copied to your clipboard' : 'The browser refused to copy. Select the text and copy it manually.', ok ? 'ok' : 'danger'))}><Copy className="h-3 w-3" />Copy</button>}
        </div>
        <div className="max-h-24 overflow-auto whitespace-pre-wrap break-words rounded-lg bg-raised px-2 py-1.5 font-mono text-xs scroll-thin">{remote || <span className="text-faint">Nothing yet</span>}</div>
      </div>
    </div>
  )
}

// ---------- Connection overlay ----------

function ConnectOverlay({ ctrl, s, onEdit, onClose }: { ctrl: SessionController; s: ControllerState; onEdit: () => void; onClose: () => void }) {
  const now = useNow(s.stage !== 'failed' && s.stage !== 'disconnected')
  const [showDiag, setShowDiag] = useState(false)
  const ended = s.stage === 'failed' || s.stage === 'disconnected'
  const ex = s.category ? explain(s.category) : null
  const conn = ctrl.conn
  const stageIndex = SETUP_STAGES.findIndex((x) => x.key === s.stage)
  const waiting = s.nextRetryAt > now

  return (
    <div className="absolute inset-0 z-20 flex items-center justify-center overflow-y-auto bg-bg/95 p-4 backdrop-blur-sm animate-fade-in">
      <div className="w-full max-w-md">
        <div className="rounded-2xl border border-line bg-surface p-6 shadow-pop">
          <div className="flex items-center gap-3">
            <ProtocolIcon protocol={conn.protocol} size="lg" />
            <div className="min-w-0">
              <div className="truncate text-[15px] font-semibold">{conn.name}</div>
              <div className="truncate font-mono text-xs text-muted">{conn.username ? conn.username + '@' : ''}{conn.hostname}:{conn.port}</div>
            </div>
          </div>

          {s.hostKey ? (
            <HostKeyCard ctrl={ctrl} s={s} />
          ) : s.credPrompt ? (
            <CredentialCard ctrl={ctrl} s={s} />
          ) : s.stage === 'reconnecting' ? (
            <div className="mt-5">
              <div className="flex items-center gap-2 text-sm font-medium"><Loader2 className="h-4 w-4 animate-spin text-warn" /> Reconnecting your browser to the gateway</div>
              <p className="mt-2 text-[13px] text-muted">
                Only the link between this browser and RemoteDesk dropped. Your remote session is still running on the gateway and will be re-attached, not restarted.
              </p>
              <p className="mt-2 text-xs text-muted">
                {waiting ? `Next attempt in ${Math.ceil((s.nextRetryAt - now) / 1000)}s` : 'Attempting now'} · attempt {s.retries}
              </p>
              <div className="mt-5 flex gap-2">
                <Button onClick={() => ctrl.cancel()}>Stop and disconnect</Button>
              </div>
            </div>
          ) : ended ? (
            <div className="mt-5">
              <div className="flex items-start gap-2.5">
                {s.stage === 'failed' && s.category !== 'cancelled'
                  ? <AlertTriangle className="mt-0.5 h-[18px] w-[18px] shrink-0 text-danger" />
                  : <WifiOff className="mt-0.5 h-[18px] w-[18px] shrink-0 text-muted" />}
                <div className="min-w-0">
                  <div className="text-sm font-semibold">{ex?.title || 'Disconnected'}</div>
                  <p className="mt-1 text-[13px] text-muted">{ex?.message}</p>
                  {ex && <p className="mt-1.5 text-[13px]">{ex.action}</p>}
                </div>
              </div>
              {s.sessionLost && s.wasActive && s.category !== 'cancelled' && (
                <Alert tone="info" className="mt-4">
                  Reconnecting starts a <b>new</b> remote session; the previous one is not restored.
                  {conn.protocol === 'rdp' && ' Windows normally keeps you signed in, so your open applications should still be there.'}
                  {conn.protocol === 'ssh' && ' Programs that were running in the old shell may have stopped.'}
                </Alert>
              )}
              <div className="mt-5 flex flex-wrap gap-2">
                <Button variant="primary" data-autofocus onClick={() => void ctrl.connect()}><RefreshCw className="h-4 w-4" />{s.wasActive ? 'Reconnect' : 'Try again'}</Button>
                {s.stage === 'failed' && !ex?.retryable && <Button onClick={onEdit}><Pencil className="h-4 w-4" />Edit connection</Button>}
                <Button variant="ghost" onClick={onClose}>Close tab</Button>
              </div>
            </div>
          ) : (
            <div className="mt-5">
              <ol className="space-y-2.5">
                {SETUP_STAGES.map((st, i) => {
                  const done = i < stageIndex, current = i === stageIndex
                  return (
                    <li key={st.key} className={cx('flex items-center gap-2.5 text-[13px] transition-colors', done ? 'text-muted' : current ? 'text-fg font-medium' : 'text-faint')}>
                      <span className="flex h-4 w-4 shrink-0 items-center justify-center">
                        {done ? <Check className="h-4 w-4 text-ok" /> : current ? <Loader2 className="h-4 w-4 animate-spin text-accent" /> : <span className="h-1.5 w-1.5 rounded-full bg-line" />}
                      </span>
                      {st.label}{current ? '...' : ''}
                    </li>
                  )
                })}
              </ol>
              {waiting && (
                <Alert tone="warn" className="mt-4" title={`Retrying in ${Math.ceil((s.nextRetryAt - now) / 1000)}s (attempt ${s.retries + 1})`}>
                  {s.detail}
                </Alert>
              )}
              {s.slow && !waiting && (
                <Alert tone="info" className="mt-4" title="This is taking longer than usual">
                  {s.stage === 'host' ? 'The remote computer is slow to answer. It may be waking up, or a firewall may be dropping the connection.'
                    : s.stage === 'initializing' ? 'The remote computer accepted the connection and is preparing the session.'
                    : 'Still working. You can keep waiting or cancel.'}
                </Alert>
              )}
              <div className="mt-5 flex items-center justify-between">
                <span className="font-mono text-xs text-faint">{((now - s.attemptStarted) / 1000).toFixed(0)}s</span>
                <Button onClick={() => ctrl.cancel()}>Cancel</Button>
              </div>
            </div>
          )}
        </div>

        <button className="mx-auto mt-3 flex items-center gap-1 text-xs text-muted hover:text-fg" onClick={() => setShowDiag((v) => !v)}>
          <ChevronDown className={cx('h-3.5 w-3.5 transition-transform', showDiag && 'rotate-180')} /> Connection details
        </button>
        {showDiag && <Diagnostics ctrl={ctrl} s={s} now={now} />}
      </div>
    </div>
  )
}

function Diagnostics({ ctrl, s, now }: { ctrl: SessionController; s: ControllerState; now: number }) {
  const rows: [string, React.ReactNode][] = [
    ['Stage', s.stage],
    ['Error category', s.category || '-'],
    ['Timestamp', new Date(s.errorAt || now).toLocaleTimeString()],
    ['Elapsed', s.attemptStarted ? `${(((s.errorAt || now) - s.attemptStarted) / 1000).toFixed(1)}s` : '-'],
    ['Gateway', s.gateway ? `${s.gateway}${s.gatewayDetail ? ' (' + s.gatewayDetail + ')' : ''}` : 'not checked'],
    ['Transport', s.transport || '-'],
    ['Retry count', String(s.retries)],
  ]
  return (
    <div className="mt-2 animate-pop-in rounded-xl border border-line bg-surface p-4 text-xs">
      <dl className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-1.5">
        {rows.map(([k, v]) => (<div key={k} className="contents"><dt className="text-muted">{k}</dt><dd className="min-w-0 break-words font-mono">{v}</dd></div>))}
      </dl>
      {s.detail && <div className="mt-3 rounded-lg bg-raised px-2.5 py-2 font-mono text-[11px] leading-relaxed text-muted break-words">{s.detail}</div>}
      <Button size="sm" className="mt-3" onClick={() => void copyText(ctrl.diagnostics()).then((ok) => toast(ok ? 'Diagnostics copied' : 'The browser refused to copy.', ok ? 'ok' : 'danger'))}>
        <Copy className="h-3.5 w-3.5" />Copy diagnostics
      </Button>
    </div>
  )
}

function HostKeyCard({ ctrl, s }: { ctrl: SessionController; s: ControllerState }) {
  const hk = s.hostKey!
  const changed = hk.status === 'changed'
  return (
    <div className="mt-5">
      <div className="flex items-start gap-2.5">
        {changed ? <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-danger" /> : <ShieldQuestion className="mt-0.5 h-5 w-5 shrink-0 text-warn" />}
        <div>
          <div className="text-sm font-semibold">{changed ? 'Warning: this host\'s identity has changed' : 'Verify this host\'s identity'}</div>
          <p className="mt-1 text-[13px] text-muted">
            {changed
              ? 'The key this server presented does not match the one you trusted before. This can happen after a reinstall, but it is also what an interception attack looks like. Only continue if you know why it changed.'
              : 'This is the first time you are connecting to this host. Compare the fingerprint with one from a trusted source before continuing.'}
          </p>
        </div>
      </div>
      <dl className="mt-4 space-y-2 rounded-lg bg-raised p-3 text-xs">
        <div><dt className="text-muted">Host</dt><dd className="font-mono">{hk.host}:{hk.port}</dd></div>
        <div><dt className="text-muted">{hk.key_type} fingerprint</dt><dd className="break-all font-mono">{hk.fingerprint}</dd></div>
        {changed && <div><dt className="text-muted">Previously trusted</dt><dd className="break-all font-mono text-danger">{hk.previous}</dd></div>}
      </dl>
      <div className="mt-5 flex gap-2">
        <Button variant={changed ? 'danger' : 'primary'} onClick={() => ctrl.answerHostKey(true)}>{changed ? 'Replace key and continue' : 'Trust and continue'}</Button>
        <Button data-autofocus onClick={() => ctrl.answerHostKey(false)}>Cancel</Button>
      </div>
    </div>
  )
}

function CredentialCard({ ctrl, s }: { ctrl: SessionController; s: ControllerState }) {
  const p = s.credPrompt!
  const [values, setValues] = useState<Record<string, string>>({})
  return (
    <form className="mt-5" onSubmit={(e) => { e.preventDefault(); ctrl.answerPrompt(values) }}>
      <div className="text-sm font-semibold">Credentials required</div>
      <p className="mt-1 text-[13px] text-muted">Enter the credentials for {p.title}. They are used for this session only and are not saved.</p>
      <div className="mt-4 space-y-3">
        {p.fields.map((f, i) => (
          <div key={f.name}>
            <label className="mb-1.5 block text-[13px] font-medium">{f.label}</label>
            <Input autoFocus={i === 0} type={f.secret ? 'password' : 'text'} autoComplete="off" value={values[f.name] || ''}
              onChange={(e) => setValues({ ...values, [f.name]: e.target.value })} />
          </div>
        ))}
      </div>
      <div className="mt-5 flex gap-2">
        <Button variant="primary" type="submit">Continue</Button>
        <Button type="button" onClick={() => ctrl.answerPrompt(null)}>Cancel</Button>
      </div>
    </form>
  )
}
