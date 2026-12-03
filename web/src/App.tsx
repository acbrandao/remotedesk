import { useCallback, useEffect, useState } from 'react'
import { api, setCsrf, setUnauthorizedHandler, type Connection, type ConnectionInput, type ConnStatus, type User } from './lib/api'
import { createStore, useStore } from './lib/store'
import { navigate, usePath } from './lib/router'
import { ConfirmHost, Spinner, ToastHost, toast } from './components/ui'
import { AuthPage } from './pages/Auth'
import { Shell } from './components/Shell'
import { Dashboard } from './pages/Dashboard'
import { ConnectionsPage } from './pages/Connections'
import { SessionsPage } from './pages/Sessions'
import { ActivityPage } from './pages/Activity'
import { AccountPage } from './pages/Account'
import { AdminPage } from './pages/Admin'
import { ConnectionForm } from './components/ConnectionForm'
import { Workspace } from './workspace/Workspace'
import { closeAllTabs, restoreTabs } from './workspace/tabs'

// ---------- app-wide data ----------
interface AppData {
  user: User | null
  ready: boolean
  connections: Connection[]
  loaded: boolean
  statuses: Record<string, ConnStatus>
  statusAt: number
}
export const appStore = createStore<AppData>({ user: null, ready: false, connections: [], loaded: false, statuses: {}, statusAt: 0 })
export const useApp = () => useStore(appStore)

export async function refreshConnections() {
  const { connections } = await api.connections()
  appStore.set((s) => ({ ...s, connections, loaded: true }))
  return connections
}

let statusBusy = false
export async function refreshStatuses() {
  if (statusBusy) return
  statusBusy = true
  try {
    const r = await api.statuses()
    appStore.set((s) => ({ ...s, statuses: r.statuses, statusAt: r.checked_at }))
  } catch { /* availability is best-effort */ } finally { statusBusy = false }
}

export function signedIn(user: User, csrf: string) {
  setCsrf(csrf)
  appStore.set((s) => ({ ...s, user, ready: true }))
}

export async function signOut() {
  closeAllTabs()
  try { await api.logout() } catch { /* cookie is cleared regardless */ }
  setCsrf('')
  appStore.set({ user: null, ready: true, connections: [], loaded: false, statuses: {}, statusAt: 0 })
  navigate('/login')
}

// The connection editor is opened from many places.
const editorStore = createStore<{ open: boolean; id: number | null; initial?: Partial<ConnectionInput> }>({ open: false, id: null })
export const openEditor = (id: number | null = null, initial?: Partial<ConnectionInput>) => editorStore.set({ open: true, id, initial })

const AUTH_PATHS = ['/login', '/register', '/forgot', '/reset']

export function App() {
  const { user, ready, connections } = useApp()
  const path = usePath()
  const editor = useStore(editorStore)
  const [bootError, setBootError] = useState('')

  const boot = useCallback(async () => {
    setBootError('')
    try {
      const me = await api.me()
      signedIn(me.user, me.csrf)
    } catch (e: any) {
      if (e.status === 401) appStore.set((s) => ({ ...s, user: null, ready: true }))
      else setBootError(e.message)
    }
  }, [])

  useEffect(() => {
    setUnauthorizedHandler(() => {
      if (appStore.get().user) {
        closeAllTabs()
        appStore.set((s) => ({ ...s, user: null }))
        toast('Your session expired. Please sign in again.', 'info')
      }
    })
    void boot()
  }, [boot])

  // Load data once signed in; refresh availability on a slow cadence and
  // only while the page is visible.
  useEffect(() => {
    if (!user) return
    void refreshConnections().then((list) => { restoreTabs(list); void refreshStatuses() }).catch((e) => toast(e.message, 'danger'))
    const t = setInterval(() => { if (document.visibilityState === 'visible') void refreshStatuses() }, 60000)
    return () => clearInterval(t)
  }, [user])

  useEffect(() => {
    if (!ready) return
    if (!user && !AUTH_PATHS.includes(path)) navigate('/login', true)
    if (user && (AUTH_PATHS.includes(path) && path !== '/reset')) navigate('/', true)
  }, [ready, user, path])

  if (bootError) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-3 p-6 text-center">
        <div className="text-sm font-semibold">RemoteDesk is unavailable</div>
        <div className="max-w-sm text-[13px] text-muted">{bootError}</div>
        <button className="text-[13px] font-medium text-accent hover:underline" onClick={() => void boot()}>Try again</button>
      </div>
    )
  }
  if (!ready) return <div className="flex h-full items-center justify-center"><Spinner className="h-5 w-5" /></div>

  let page: React.ReactNode
  if (!user || path === '/reset') {
    page = <AuthPage path={AUTH_PATHS.includes(path) ? path : '/login'} />
  } else {
    const content =
      path === '/connections' ? <ConnectionsPage />
      : path === '/favorites' ? <ConnectionsPage favorites />
      : path === '/sessions' ? <SessionsPage />
      : path === '/activity' ? <ActivityPage />
      : path === '/account' ? <AccountPage />
      : path === '/admin' && user.role === 'admin' ? <AdminPage />
      : <Dashboard />
    page = (<>
      <Shell path={path}>{content}</Shell>
      <Workspace onEdit={(id) => openEditor(id)} />
      {editor.open && (
        <ConnectionForm connection={connections.find((c) => c.id === editor.id) || null} initial={editor.initial} onClose={() => editorStore.set({ open: false, id: null })} />
      )}
    </>)
  }
  return (<>{page}<ConfirmHost /><ToastHost /></>)
}
