import { useEffect, useState } from 'react'
import { History, MonitorPlay, Play, X } from 'lucide-react'
import { api, type LiveSession, type SessionRow } from '../lib/api'
import { dateTime, duration, timeAgo } from '../lib/format'
import { explain } from '../lib/errors'
import { useApp } from '../App'
import { Badge, Button, Card, confirmDialog, EmptyState, PageHeader, ProtocolIcon, Spinner, toast } from '../components/ui'
import { openSession, useTabs, activateTab } from '../workspace/tabs'

function reasonText(r: string) {
  if (!r) return ''
  const [cat, ...rest] = r.split(': ')
  const ex = explain(cat)
  return ex.title === 'Unexpected error' && cat !== 'internal_error' ? r : `${ex.title}${rest.length ? ' - ' + rest.join(': ') : ''}`
}

export function SessionsPage() {
  const { connections } = useApp()
  const { tabs } = useTabs()
  const [rows, setRows] = useState<SessionRow[] | null>(null)
  const [live, setLive] = useState<LiveSession[]>([])
  const load = () => {
    api.sessions(100).then((r) => setRows(r.sessions)).catch((e) => toast(e.message, 'danger'))
    api.activeSessions().then((r) => setLive(r.sessions)).catch(() => {})
  }
  useEffect(load, [tabs.length])

  const end = async (s: LiveSession) => {
    if (!(await confirmDialog({ title: 'End this session?', message: `${s.connection_name} will be disconnected${s.attached ? ' wherever it is open' : ''}.`, confirm: 'End session', danger: true }))) return
    try { await api.endSession(s.id); toast('Session ended'); load() } catch (e) { toast((e as Error).message, 'danger') }
  }

  return (<>
    <PageHeader title="Recent Sessions" description="Your remote sessions, newest first." />
    {live.length > 0 && (
      <Card className="mb-6 divide-y divide-line">
        <div className="flex items-center gap-2 px-4 py-2.5 text-xs font-semibold text-muted"><MonitorPlay className="h-3.5 w-3.5 text-accent" />Active now</div>
        {live.map((s) => {
          const tab = tabs.find((t) => t.ctrl.sid === s.id)
          return (
            <div key={s.id} className="flex items-center gap-3 px-4 py-3">
              <ProtocolIcon protocol={s.protocol} size="sm" />
              <div className="min-w-0 flex-1">
                <div className="truncate text-[13px] font-medium">{s.connection_name}</div>
                <div className="text-xs text-muted">Started {timeAgo(s.started_at).toLowerCase()} · {tab ? 'in this window' : s.attached ? 'open in another window or device' : 'waiting for the browser to reconnect'}</div>
              </div>
              {tab && <Button size="sm" onClick={() => activateTab(tab.key)}>Show</Button>}
              <Button size="sm" variant="ghost" className="hover:text-danger" onClick={() => void end(s)}><X className="h-3.5 w-3.5" />End</Button>
            </div>
          )
        })}
      </Card>
    )}
    {rows === null ? <div className="flex justify-center py-16"><Spinner className="h-5 w-5" /></div>
      : rows.length === 0 ? <EmptyState icon={<History className="h-5 w-5" />} title="No sessions yet">Sessions appear here once you connect to a computer.</EmptyState>
      : (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-[13px]">
              <thead><tr className="border-b border-line text-left text-xs text-muted">
                <th className="px-4 py-2.5 font-medium">Connection</th><th className="px-3 py-2.5 font-medium">Started</th>
                <th className="px-3 py-2.5 font-medium">Duration</th><th className="px-3 py-2.5 font-medium">Outcome</th><th className="px-4 py-2.5" />
              </tr></thead>
              <tbody>
                {rows.map((r) => {
                  const conn = connections.find((c) => c.id === r.connection_id)
                  const running = !r.ended_at
                  return (
                    <tr key={r.id} className="border-b border-line last:border-0 hover:bg-raised/50">
                      <td className="px-4 py-2.5"><div className="flex items-center gap-2.5"><ProtocolIcon protocol={r.protocol} size="sm" /><span className="font-medium">{r.connection_name}</span></div></td>
                      <td className="whitespace-nowrap px-3 py-2.5 text-xs text-muted" title={dateTime(r.started_at)}>{timeAgo(r.started_at)}</td>
                      <td className="whitespace-nowrap px-3 py-2.5 text-xs text-muted">{running ? '-' : duration(r.ended_at - r.started_at)}{r.init_ms ? <span className="text-faint"> · ready in {(r.init_ms / 1000).toFixed(1)}s</span> : null}</td>
                      <td className="px-3 py-2.5">
                        {running ? <Badge tone="accent">Active</Badge>
                          : r.status === 'failed' ? <span className="text-xs"><Badge tone="danger">Failed</Badge> <span className="text-muted">{reasonText(r.disconnect_reason)}</span></span>
                          : <span className="text-xs text-muted">{reasonText(r.disconnect_reason) || 'Ended'}</span>}
                      </td>
                      <td className="px-4 py-2 text-right">{conn && <Button size="sm" variant="ghost" onClick={() => openSession(conn)}><Play className="h-3.5 w-3.5" />Connect</Button>}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </Card>
      )}
  </>)
}
