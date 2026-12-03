// SessionController: the explicit connection state machine for one tab.
//
//   idle -> validating -> authenticating -> gateway -> host -> initializing -> connected
//                                                                    |
//                               reconnecting <------ transport lost -+
//   any stage -> failed (setup error) | disconnected (session ended)
//
// The server drives the setup stages and confirms "connected" only once the
// remote session really exists. The controller adds transport selection,
// backoff with jitter, transport resume, liveness detection and
// diagnostics, and never reports a restored session the server has not
// confirmed.
import { api, ApiError, type Connection } from '../lib/api'
import { explain } from '../lib/errors'
import { openHttp, openWebSocket, type Frame, type OpenRequest, type Transport } from './transport'

export type Stage = 'idle' | 'validating' | 'authenticating' | 'gateway' | 'host' | 'initializing' | 'connected' | 'reconnecting' | 'disconnected' | 'failed'

export const SETUP_STAGES: { key: Stage; label: string }[] = [
  { key: 'validating', label: 'Validating connection settings' },
  { key: 'authenticating', label: 'Authorizing session' },
  { key: 'gateway', label: 'Establishing secure gateway connection' },
  { key: 'host', label: 'Contacting remote computer' },
  { key: 'initializing', label: 'Initializing remote session' },
]

export interface HostKeyPrompt { status: 'unknown' | 'changed'; host: string; port: number; key_type: string; fingerprint: string; previous: string }
export interface CredPrompt { title: string; fields: { name: string; label: string; secret: boolean }[] }

export interface ControllerState {
  stage: Stage
  stageSince: number
  attemptStarted: number
  connectedAt: number
  category: string
  detail: string
  errorAt: number
  wasActive: boolean
  /** The previous remote session is known to be gone. */
  sessionLost: boolean
  /** Transport was restored to the same remote session. */
  resumedAt: number
  retries: number
  nextRetryAt: number
  transport: '' | 'websocket' | 'http'
  initMs: number
  gateway: '' | 'ok' | 'down' | 'unknown'
  gatewayDetail: string
  hostKey: HostKeyPrompt | null
  credPrompt: CredPrompt | null
  slow: boolean
}

/** What a protocol view must provide. */
export interface ViewBinding {
  openParams(): Partial<OpenRequest>
  onData(f: Frame): void
  /** A new remote session is about to start; discard any old display state. */
  onNewSession(): void
  onConnected(resumed: boolean): void
}

const MAX_AUTO_RETRIES = 4
const MAX_RESUME_ATTEMPTS = 7
const LIVENESS_MS = 40000
const SLOW_MS = 12000
const AUTO_RETRY_CATEGORIES = new Set(['gateway_unavailable'])
const NO_CREDENTIALS_YET: Stage[] = ['idle', 'validating', 'authenticating', 'gateway']

let preferHttp = false // set once WebSockets have proven unusable on this page

export class SessionController {
  readonly key: string
  readonly conn: Connection
  sid = ''
  holdable = false
  private st: ControllerState
  private listeners = new Set<() => void>()
  private transport: Transport | null = null
  private view: ViewBinding | null = null
  private retryTimer = 0
  private livenessTimer = 0
  private lastFrameAt = 0
  private slowTimer = 0
  private busy = false
  private closedFrameSeen = false
  private resumeAttempts = 0
  private wsFailures = 0
  private disposed = false
  private localAnswer: ((values: Record<string, string> | null) => void) | null = null

  constructor(conn: Connection, opts: { key: string; resumeSid?: string }) {
    this.conn = conn
    this.key = opts.key
    this.st = {
      stage: 'idle', stageSince: Date.now(), attemptStarted: 0, connectedAt: 0, category: '', detail: '', errorAt: 0,
      wasActive: false, sessionLost: false, resumedAt: 0, retries: 0, nextRetryAt: 0, transport: '', initMs: 0,
      gateway: '', gatewayDetail: '', hostKey: null, credPrompt: null, slow: false,
    }
    this.holdable = conn.protocol === 'ssh'
    if (opts.resumeSid) this.sid = opts.resumeSid
    window.addEventListener('online', this.onOnline)
  }

  // ----- observable state -----
  get state() { return this.st }
  subscribe = (l: () => void) => { this.listeners.add(l); return () => { this.listeners.delete(l) } }
  getState = () => this.st
  private set(patch: Partial<ControllerState>) {
    if (patch.stage && patch.stage !== this.st.stage) {
      patch.stageSince = Date.now()
      patch.slow = false
      this.armSlowTimer(patch.stage)
    }
    this.st = { ...this.st, ...patch }
    this.listeners.forEach((l) => l())
  }

  // ----- view binding -----
  bind(view: ViewBinding) {
    this.view = view
    if (this.st.stage === 'idle') {
      if (this.sid && this.holdable) void this.resume(true)
      else if (this.sid) this.restoredNonResumable()
      else void this.connect()
    }
    return () => { if (this.view === view) this.view = null }
  }

  /** Sends a frame to the remote session. */
  send(f: Frame) {
    if (this.st.stage === 'connected') this.transport?.send(f)
  }
  sendControl(msg: Record<string, unknown>) {
    this.transport?.send('#' + JSON.stringify(msg))
  }

  // ----- user actions -----
  /** Starts a brand-new remote session (initial connect, retry, reconnect). */
  async connect(isAutoRetry = false) {
    if (this.busy || this.disposed) return // duplicate-click guard
    clearTimeout(this.retryTimer)
    if (!isAutoRetry) { this.set({ retries: 0 }); this.wsFailures = 0 }
    this.sid = ''
    this.closedFrameSeen = false
    this.view?.onNewSession()
    this.set({ stage: 'validating', attemptStarted: Date.now(), category: '', detail: '', errorAt: 0, wasActive: false,
      sessionLost: false, resumedAt: 0, hostKey: null, credPrompt: null, nextRetryAt: 0, connectedAt: 0, initMs: 0 })
    await this.openTransport({ connection_id: this.conn.id, ...(this.view?.openParams() || {}) }, false)
  }

  /** Re-attaches a new transport to the existing remote session (SSH). */
  private async resume(fromReload = false) {
    if (this.busy || this.disposed || !this.sid) return
    this.resumeAttempts++
    this.closedFrameSeen = false
    this.set({ stage: 'reconnecting', attemptStarted: this.st.attemptStarted || Date.now(), nextRetryAt: 0,
      detail: fromReload ? 'Page reloaded; re-attaching to the running session' : this.st.detail })
    await this.openTransport({ connection_id: this.conn.id, resume: this.sid, ...(this.view?.openParams() || {}) }, true)
  }

  cancel() {
    clearTimeout(this.retryTimer)
    if (this.transport) {
      this.sendControl({ t: 'close' })
      const t = this.transport
      this.transport = null
      setTimeout(() => t.close(), 50)
    }
    this.busy = false
    this.stopTimers()
    this.set({ stage: this.st.wasActive ? 'disconnected' : 'failed', category: 'cancelled', detail: 'Cancelled by user', errorAt: Date.now(),
      hostKey: null, credPrompt: null, nextRetryAt: 0, sessionLost: true })
  }

  /** Ends the session and releases everything (tab closed). */
  dispose() {
    this.disposed = true
    clearTimeout(this.retryTimer)
    this.stopTimers()
    window.removeEventListener('online', this.onOnline)
    if (this.transport) {
      this.sendControl({ t: 'close' })
      const t = this.transport
      this.transport = null
      setTimeout(() => t.close(), 50)
    }
    this.listeners.clear()
  }

  answerHostKey(accept: boolean) {
    this.sendControl({ t: 'hostkey', accept })
    this.set({ hostKey: null })
  }

  answerPrompt(values: Record<string, string> | null) {
    if (this.localAnswer) {
      const fn = this.localAnswer
      this.localAnswer = null
      this.set({ credPrompt: null })
      fn(values)
      if (!values) this.cancel()
      return
    }
    this.sendControl(values ? { t: 'answer', values } : { t: 'answer', cancel: true })
    this.set({ credPrompt: null })
  }

  /** Shows a credential prompt whose answer is delivered by the view (RDP/VNC "required" parameters). */
  promptLocal(prompt: CredPrompt, answer: (values: Record<string, string> | null) => void) {
    this.localAnswer = answer
    this.set({ credPrompt: prompt })
  }

  /** Sends a frame while the session is still being set up (credential replies). */
  sendDuringSetup(f: Frame) {
    this.transport?.send(f)
  }

  /** Text for the "copy diagnostics" button. Contains no secrets or tokens. */
  diagnostics(): string {
    const s = this.st
    const ex = s.category ? explain(s.category) : null
    return [
      `RemoteDesk connection diagnostics`,
      `Connection:   ${this.conn.name} (${this.conn.protocol.toUpperCase()} ${this.conn.hostname}:${this.conn.port})`,
      `Stage:        ${s.stage}`,
      `Category:     ${s.category || '-'}${ex ? ` (${ex.title})` : ''}`,
      `Detail:       ${s.detail || '-'}`,
      `Timestamp:    ${s.errorAt ? new Date(s.errorAt).toISOString() : new Date().toISOString()}`,
      `Elapsed:      ${s.attemptStarted ? ((Date.now() - s.attemptStarted) / 1000).toFixed(1) + 's' : '-'}`,
      `Gateway:      ${s.gateway || 'not checked'}${s.gatewayDetail ? ' - ' + s.gatewayDetail : ''}`,
      `Transport:    ${s.transport || '-'}`,
      `Retries:      ${s.retries}`,
      `Session init: ${s.initMs ? s.initMs + ' ms' : '-'}`,
      `Browser:      ${navigator.userAgent}`,
    ].join('\n')
  }

  // ----- transport lifecycle -----
  private async openTransport(req: OpenRequest, resuming: boolean) {
    this.busy = true
    let t: Transport | null = null
    let wsError = ''
    if (!preferHttp) {
      try {
        t = await openWebSocket(req)
      } catch (e) {
        wsError = (e as Error).message
        this.wsFailures++
        if (this.wsFailures >= 2) preferHttp = true
      }
    }
    if (!t && (preferHttp || this.wsFailures >= 2)) {
      try {
        t = await openHttp(req)
      } catch (e) {
        wsError = (wsError ? wsError + '; ' : '') + (e instanceof ApiError ? e.message : (e as Error).message)
      }
    }
    if (this.disposed) { t?.close(); return }
    if (!t) {
      this.busy = false
      this.transportFailed(wsError, resuming)
      return
    }
    this.transport = t
    this.set({ transport: t.kind })
    t.onframe = (f) => { if (this.transport === t) this.onFrame(f) }
    t.onclose = (info) => { if (this.transport === t) this.onTransportClosed(info.detail) }
    this.touchLiveness()
  }

  /** The transport could not be opened at all. */
  private async transportFailed(detail: string, resuming: boolean) {
    if (resuming) { this.scheduleResume(detail); return }
    if (this.st.retries < MAX_AUTO_RETRIES) { this.scheduleRetry(detail); return }
    // Work out which hop is broken so the message points at the right thing.
    let category = 'websocket_failure'
    try {
      const g = await api.gatewayStatus()
      this.set({ gateway: g.ok ? 'ok' : 'down', gatewayDetail: g.detail })
      if (!g.ok) category = 'gateway_unavailable'
    } catch {
      category = 'app_unavailable'
      this.set({ gateway: 'unknown', gatewayDetail: 'RemoteDesk server not reachable' })
    }
    this.fail(category, detail)
  }

  private onFrame(f: Frame) {
    this.touchLiveness()
    if (typeof f === 'string' && f.charCodeAt(0) === 35 /* # */) {
      let msg: any
      try { msg = JSON.parse(f.slice(1)) } catch { return }
      this.onControl(msg)
      return
    }
    this.view?.onData(f)
  }

  private onControl(msg: any) {
    switch (msg.t) {
      case 'ka':
        return
      case 'sid':
        this.sid = msg.sid
        this.holdable = !!msg.holdable
        return
      case 'stage':
        if (this.st.stage !== 'connected') this.set({ stage: msg.stage })
        return
      case 'hostkey':
        this.set({ hostKey: msg })
        return
      case 'prompt':
        this.set({ credPrompt: { title: msg.title, fields: msg.fields } })
        return
      case 'ready': {
        this.busy = false
        this.sid = msg.sid || this.sid
        this.resumeAttempts = 0
        const resumed = !!msg.resumed
        this.set({ stage: 'connected', wasActive: true, connectedAt: resumed ? this.st.connectedAt || Date.now() : Date.now(),
          resumedAt: resumed ? Date.now() : 0, initMs: resumed ? this.st.initMs : msg.init_ms || 0, category: '', detail: '',
          retries: 0, hostKey: null, credPrompt: null })
        this.view?.onConnected(resumed)
        return
      }
      case 'closed':
        this.closedFrameSeen = true
        this.onServerClosed(msg)
        return
    }
  }

  /** The server ended the session and told us why. */
  private onServerClosed(msg: { category: string; detail: string; was_active: boolean; resume_failed?: boolean }) {
    this.dropTransport()
    this.busy = false
    if (msg.resume_failed) {
      this.sid = ''
      this.set({ stage: 'disconnected', category: 'session_dropped', errorAt: Date.now(), sessionLost: true, wasActive: true,
        detail: 'The browser reconnected, but the previous remote session had already ended on the gateway. Reconnecting will start a new session.' })
      return
    }
    const wasActive = msg.was_active || this.st.wasActive
    if (!wasActive && AUTO_RETRY_CATEGORIES.has(msg.category) && this.st.retries < MAX_AUTO_RETRIES) {
      this.scheduleRetry(msg.detail)
      return
    }
    if (msg.category === 'gateway_unavailable') this.set({ gateway: 'down', gatewayDetail: msg.detail })
    if (wasActive) {
      this.sid = ''
      this.set({ stage: 'disconnected', category: msg.category, detail: msg.detail, errorAt: Date.now(), sessionLost: true })
    } else {
      this.fail(msg.category, msg.detail)
    }
  }

  /** The transport dropped without the server saying the session ended. */
  private onTransportClosed(detail: string) {
    this.dropTransport()
    this.busy = false
    if (this.closedFrameSeen || this.disposed) return
    const st = this.st
    if (st.stage === 'connected' || st.stage === 'reconnecting') {
      if (this.holdable && this.sid) {
        // The remote session is held on the gateway; try to re-attach.
        this.resumeAttempts = 0
        this.set({ stage: 'reconnecting', detail: `Browser connection lost (${detail}). The remote session is kept running on the gateway while we reconnect.`, attemptStarted: Date.now() })
        this.scheduleResume(detail)
      } else {
        this.sid = ''
        this.set({ stage: 'disconnected', category: 'session_dropped', errorAt: Date.now(), sessionLost: true,
          detail: `${detail}. The remote desktop session ended when the browser connection dropped.` })
      }
      return
    }
    // Lost during setup. If no credentials had been sent yet, it is safe to
    // try again automatically; otherwise let the user decide.
    if (NO_CREDENTIALS_YET.includes(st.stage) && st.retries < MAX_AUTO_RETRIES) {
      this.scheduleRetry(detail)
      return
    }
    this.fail('session_dropped', `${detail} during "${st.stage}"`)
  }

  private dropTransport() {
    const t = this.transport
    this.transport = null
    t?.close()
    this.stopTimers()
  }

  private fail(category: string, detail: string) {
    this.busy = false
    this.stopTimers()
    this.set({ stage: 'failed', category, detail, errorAt: Date.now(), hostKey: null, credPrompt: null, nextRetryAt: 0 })
    if (category === 'gateway_unavailable' || category === 'session_dropped' || category === 'timeout') void this.checkGateway()
  }

  private async checkGateway() {
    try {
      const g = await api.gatewayStatus()
      this.set({ gateway: g.ok ? 'ok' : 'down', gatewayDetail: g.detail })
    } catch {
      this.set({ gateway: 'unknown', gatewayDetail: 'RemoteDesk server not reachable' })
    }
  }

  // Exponential backoff with full jitter: delay = random(0.5..1) * base * 2^n
  private backoff(n: number, base = 1000, cap = 30000) {
    return Math.min(cap, base * 2 ** n) * (0.5 + Math.random() * 0.5)
  }

  private scheduleRetry(detail: string) {
    const n = this.st.retries
    const delay = this.backoff(n)
    this.set({ stage: 'gateway', retries: n + 1, nextRetryAt: Date.now() + delay, detail: `Retrying after: ${detail}` })
    this.retryTimer = window.setTimeout(() => void this.connect(true), delay)
  }

  private scheduleResume(detail: string) {
    if (this.resumeAttempts >= MAX_RESUME_ATTEMPTS) {
      this.sid = ''
      this.set({ stage: 'disconnected', category: 'session_dropped', errorAt: Date.now(), sessionLost: true,
        detail: `Could not reconnect the browser after ${this.resumeAttempts} attempts (${detail}). The remote session will be ended by the gateway shortly.` })
      void this.checkGateway()
      return
    }
    const delay = this.resumeAttempts === 0 ? 300 : this.backoff(this.resumeAttempts - 1, 1000, 15000)
    this.set({ stage: 'reconnecting', retries: this.st.retries + 1, nextRetryAt: Date.now() + delay })
    this.retryTimer = window.setTimeout(() => void this.resume(), delay)
  }

  private restoredNonResumable() {
    this.sid = ''
    this.set({ stage: 'disconnected', category: 'session_dropped', sessionLost: true, wasActive: true, errorAt: Date.now(),
      detail: 'The page was reloaded, which ended the remote desktop session. Reconnect to start a new one.' })
  }

  private onOnline = () => {
    // Network came back: skip the remaining backoff delay.
    if ((this.st.stage === 'reconnecting' || this.st.nextRetryAt) && !this.busy) {
      clearTimeout(this.retryTimer)
      if (this.st.stage === 'reconnecting' && this.sid) void this.resume()
      else if (this.st.nextRetryAt) void this.connect(true)
    }
  }

  // ----- timers -----
  private touchLiveness() {
    this.lastFrameAt = Date.now()
    if (this.livenessTimer) return
    this.livenessTimer = window.setInterval(() => {
      // No frames (not even keepalives) for too long: the path is dead even
      // if the socket has not noticed yet.
      if (Date.now() - this.lastFrameAt < LIVENESS_MS) return
      const t = this.transport
      if (t) this.onTransportClosed('no data received for 40 s')
      t?.close()
    }, 5000)
  }

  private armSlowTimer(stage: Stage) {
    clearTimeout(this.slowTimer)
    if (SETUP_STAGES.some((s) => s.key === stage) || stage === 'reconnecting') {
      this.slowTimer = window.setTimeout(() => { if (this.st.stage === stage && !this.st.hostKey && !this.st.credPrompt) this.set({ slow: true }) }, SLOW_MS)
    }
  }

  private stopTimers() {
    clearInterval(this.livenessTimer)
    this.livenessTimer = 0
    clearTimeout(this.slowTimer)
  }
}
