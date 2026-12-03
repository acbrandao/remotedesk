import { useEffect, useState } from 'react'
import { ArrowRight, MonitorPlay, Plus, Server, Star, Wifi } from 'lucide-react'
import { api, type LiveSession } from '../lib/api'
import { openEditor, useApp } from '../App'
import { navigate } from '../lib/router'
import { Button, Card, EmptyState, Spinner } from '../components/ui'
import { ConnectionCard } from './Connections'
import { useTabs } from '../workspace/tabs'

/** One segment of the combined status strip. */
function Stat({ icon, label, value, sub, onClick }: { icon: React.ReactNode; label: string; value: React.ReactNode; sub?: string; onClick?: () => void }) {
  const Tag = onClick ? 'button' : 'div'
  return (
    <Tag onClick={onClick} title={sub}
      className={'flex min-w-0 items-center gap-2.5 px-4 py-2.5 text-left ' + (onClick ? 'transition-colors hover:bg-raised/60' : '')}>
      <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-raised text-muted [&>svg]:h-3.5 [&>svg]:w-3.5">{icon}</span>
      <span className="min-w-0">
        <span className="block text-base font-semibold leading-tight tabular-nums">{value}</span>
        <span className="block truncate text-2xs text-muted">{label}</span>
      </span>
    </Tag>
  )
}

function Section({ title, to, children }: { title: string; to?: string; children: React.ReactNode }) {
  return (
    <section className="mt-6">
      <div className="mb-3 flex items-center justify-between">
        <h2 className="text-sm font-semibold">{title}</h2>
        {to && <button onClick={() => navigate(to)} className="flex items-center gap-1 text-xs font-medium text-muted hover:text-fg">View all <ArrowRight className="h-3 w-3" /></button>}
      </div>
      {children}
    </section>
  )
}

const CARD_GRID = 'grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4'

export function Dashboard() {
  const { user, connections, statuses, loaded } = useApp()
  const { tabs } = useTabs()
  const [active, setActive] = useState<LiveSession[] | null>(null)
  // Server-side truth for active sessions (includes other browsers/devices).
  useEffect(() => { api.activeSessions().then((r) => setActive(r.sessions)).catch(() => setActive([])) }, [tabs.length])

  const live = new Set(tabs.filter((t) => t.ctrl.state.stage === 'connected').map((t) => t.ctrl.conn.id))
  const favorites = connections.filter((c) => c.is_favorite)
  const recent = connections.filter((c) => c.last_connected_at).sort((a, b) => b.last_connected_at - a.last_connected_at).slice(0, 8)
  const shown = new Set(recent.map((c) => c.id))
  const otherFavorites = favorites.filter((c) => !shown.has(c.id)).slice(0, 4)
  const checked = connections.filter((c) => statuses[c.id])
  const online = checked.filter((c) => statuses[c.id].state === 'online').length
  const card = (c: (typeof connections)[number]) => <ConnectionCard key={c.id} c={c} status={statuses[c.id]} live={live.has(c.id)} compact />

  if (!loaded) return <div className="flex justify-center py-24"><Spinner className="h-5 w-5" /></div>
  return (<>
    <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold tracking-tight">Welcome back, {user?.username}</h1>
        <p className="text-sm text-muted">Pick a computer and get to work.</p>
      </div>
      <Button variant="primary" onClick={() => openEditor()}><Plus className="h-4 w-4" />New connection</Button>
    </div>

    {/* 1px gaps over the border colour draw the dividers in both the 2x2 and 1x4 layouts */}
    <Card className="grid grid-cols-2 gap-px overflow-hidden bg-line sm:grid-cols-4 [&>*]:bg-surface">
      <Stat icon={<Server />} label="Connections" value={connections.length} onClick={() => navigate('/connections')} />
      <Stat icon={<MonitorPlay />} label={active && active.length > tabs.length ? 'Active sessions (all devices)' : 'Active sessions'} value={active === null ? '-' : active.length} onClick={() => navigate('/sessions')} />
      <Stat icon={<Wifi />} label="Available now" value={checked.length ? `${online}/${checked.length}` : '-'} sub={checked.length ? 'Service port reachable from the gateway' : 'Checking'} />
      <Stat icon={<Star />} label="Favorites" value={favorites.length} onClick={() => navigate('/favorites')} />
    </Card>

    {connections.length === 0 ? (
      <div className="mt-6">
        <EmptyState icon={<Server className="h-5 w-5" />} title="Add your first computer" action={<Button variant="primary" onClick={() => openEditor()}><Plus className="h-4 w-4" />New connection</Button>}>
          Connect to Linux servers over SSH, Windows PCs over RDP, Linux desktops over VNC, and web panels over HTTPS, all from this browser.
        </EmptyState>
      </div>
    ) : (<>
      {recent.length > 0 && (
        <Section title="Recently accessed" to="/sessions">
          <div className={CARD_GRID}>{recent.map(card)}</div>
        </Section>
      )}
      {otherFavorites.length > 0 && (
        <Section title="Favorites" to="/favorites">
          <div className={CARD_GRID}>{otherFavorites.map(card)}</div>
        </Section>
      )}
      {recent.length === 0 && otherFavorites.length === 0 && (
        <Section title="Your connections" to="/connections">
          <div className={CARD_GRID}>{connections.slice(0, 8).map(card)}</div>
        </Section>
      )}
    </>)}
  </>)
}
