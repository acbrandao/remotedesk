// Opening web (HTTP/HTTPS pass-through) connections. Each opens in a new tab
// at the connection's own address. The tab must be opened synchronously in
// the click handler (pop-up blockers), then pointed at the launch URL with a
// POST so the one-time ticket never appears in a URL or browser history.
import { api, ApiError, type Connection } from '../lib/api'
import { appStore } from '../App'
import { toast } from '../components/ui'

export function openPendingWindow(title: string): { name: string; win: Window } | null {
  const name = 'rdweb' + Math.random().toString(36).slice(2)
  const win = window.open('about:blank', name)
  if (!win) {
    toast('Your browser blocked the new tab. Allow pop-ups for RemoteDesk to open web connections.', 'danger')
    return null
  }
  try {
    win.document.title = title
    const p = win.document.createElement('p')
    p.textContent = `Opening ${title}…`
    p.style.cssText = 'font:14px system-ui,sans-serif;color:#8a8f9c;padding:28px'
    win.document.body.style.cssText = 'background:#0c0d10;margin:0'
    win.document.body.appendChild(p)
  } catch { /* cosmetic only */ }
  return { name, win }
}

export async function openWebConnection(conn: Connection, pending = openPendingWindow(conn.name)) {
  if (!pending) return
  try {
    const { url, ticket } = await api.webLaunch(conn.id)
    const form = document.createElement('form')
    form.method = 'POST'
    form.action = url
    form.target = pending.name
    const input = document.createElement('input')
    input.type = 'hidden'
    input.name = 'ticket'
    input.value = ticket
    form.appendChild(input)
    document.body.appendChild(form)
    form.submit()
    form.remove()
    // Cut the new tab's link back to RemoteDesk before the device's page
    // loads, so it cannot navigate this tab (reverse tabnabbing). COOP does
    // this on HTTPS; this also covers plain-HTTP deployments.
    try { pending.win.opener = null } catch { /* already cross-origin */ }
    const at = Math.floor(Date.now() / 1000)
    appStore.set((s) => ({ ...s, connections: s.connections.map((c) => (c.id === conn.id ? { ...c, last_connected_at: at } : c)) }))
  } catch (e) {
    try { pending.win.close() } catch { /* already gone */ }
    toast((e as ApiError).message || 'Could not open the web connection.', 'danger')
  }
}

/** The address shown for a web connection, e.g. https://192.168.1.1:8443/admin */
export function webAddress(c: Pick<Connection, 'hostname' | 'port' | 'options'>): string {
  const scheme = c.options?.scheme === 'http' ? 'http' : 'https'
  const def = scheme === 'https' ? 443 : 80
  const host = c.hostname.includes(':') ? `[${c.hostname}]` : c.hostname
  const path = c.options?.path && c.options.path !== '/' ? c.options.path : ''
  return `${scheme}://${host}${c.port && c.port !== def ? ':' + c.port : ''}${path}`
}

/** Parses what the user typed into the web address field. */
export function parseWebAddress(text: string): { scheme: 'http' | 'https'; hostname: string; port: number; path: string } | null {
  const t = text.trim()
  if (!t) return null
  let u: URL
  try { u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(t) ? t : 'https://' + t) } catch { return null }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null
  if (!u.hostname || u.username || u.password) return null
  const scheme = u.protocol === 'http:' ? 'http' : 'https'
  return { scheme, hostname: u.hostname.replace(/^\[|\]$/g, ''), port: u.port ? Number(u.port) : scheme === 'https' ? 443 : 80, path: (u.pathname || '/') + u.search }
}
