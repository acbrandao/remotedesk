// Open workspace tabs. Survives page reloads (sessionStorage holds only
// connection ids and the gateway session id, which is useless without the
// HTTP-only sign-in cookie), so SSH sessions can be re-attached after a reload.
import type { Connection } from '../lib/api'
import { createStore, useStore } from '../lib/store'
import { SessionController } from './controller'
import { openWebConnection } from './web'

export interface Tab { key: string; ctrl: SessionController }

interface TabsState { tabs: Tab[]; active: string; visible: boolean }
export const tabsStore = createStore<TabsState>({ tabs: [], active: '', visible: false })
export const useTabs = () => useStore(tabsStore)

const STORAGE = 'rd.tabs'
let seq = 0

function persist() {
  const { tabs, active } = tabsStore.get()
  sessionStorage.setItem(STORAGE, JSON.stringify({
    active,
    tabs: tabs.map((t) => ({ key: t.key, id: t.ctrl.conn.id, sid: t.ctrl.holdable ? t.ctrl.sid : '', wasActive: t.ctrl.state.wasActive })),
  }))
}
tabsStore.subscribe(persist)
setInterval(persist, 2000) // picks up session ids assigned after open

/** Opens a session for a connection, or focuses an attempt already running. */
export function openSession(conn: Connection, forceNew = false) {
  if (conn.protocol === 'web') { void openWebConnection(conn); return } // own browser tab, not a workspace tab
  const { tabs } = tabsStore.get()
  if (!forceNew) {
    const existing = tabs.find((t) => t.ctrl.conn.id === conn.id && !['failed', 'disconnected'].includes(t.ctrl.state.stage))
    if (existing) {
      tabsStore.set((s) => ({ ...s, active: existing.key, visible: true }))
      return
    }
    const ended = tabs.find((t) => t.ctrl.conn.id === conn.id)
    if (ended) {
      tabsStore.set((s) => ({ ...s, active: ended.key, visible: true }))
      void ended.ctrl.connect()
      return
    }
  }
  const key = `t${Date.now().toString(36)}${++seq}`
  const ctrl = new SessionController(conn, { key })
  tabsStore.set((s) => ({ tabs: [...s.tabs, { key, ctrl }], active: key, visible: true }))
}

export function closeTab(key: string) {
  const { tabs, active } = tabsStore.get()
  const i = tabs.findIndex((t) => t.key === key)
  if (i < 0) return
  tabs[i].ctrl.dispose()
  const rest = tabs.filter((t) => t.key !== key)
  const nextActive = active === key ? (rest[i] || rest[i - 1])?.key || '' : active
  tabsStore.set({ tabs: rest, active: nextActive, visible: rest.length > 0 && tabsStore.get().visible })
}

export function closeAllTabs() {
  tabsStore.get().tabs.forEach((t) => t.ctrl.dispose())
  tabsStore.set({ tabs: [], active: '', visible: false })
  sessionStorage.removeItem(STORAGE)
}

export const showWorkspace = (visible: boolean) => tabsStore.set((s) => ({ ...s, visible: visible && s.tabs.length > 0 }))
export const activateTab = (key: string) => tabsStore.set((s) => ({ ...s, active: key, visible: true }))

/** Restores tabs saved before a reload, once the connection list is known. */
export function restoreTabs(connections: Connection[]) {
  if (tabsStore.get().tabs.length) return
  let saved: { active: string; tabs: { key: string; id: number; sid: string; wasActive: boolean }[] }
  try { saved = JSON.parse(sessionStorage.getItem(STORAGE) || '') } catch { return }
  const tabs: Tab[] = []
  for (const t of saved.tabs || []) {
    const conn = connections.find((c) => c.id === t.id)
    if (!conn || !t.wasActive || conn.protocol === 'web') continue
    // Non-resumable protocols restore into a "reconnect" state, never an
    // automatic new login.
    tabs.push({ key: t.key, ctrl: new SessionController(conn, { key: t.key, resumeSid: t.sid || 'reload' }) })
  }
  if (tabs.length) tabsStore.set({ tabs, active: tabs.some((t) => t.key === saved.active) ? saved.active : tabs[0].key, visible: true })
}
