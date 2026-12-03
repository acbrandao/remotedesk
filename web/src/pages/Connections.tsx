import { useMemo, useState } from 'react'
import { ExternalLink, Globe, ImageOff, Link2, LayoutGrid, List, Monitor, MonitorSmartphone, MoreHorizontal, Pencil, Play, Plus, Radar, RefreshCw, Search, Server, Star, Terminal, Trash2, CopyPlus } from 'lucide-react'
import { api, type Connection, type ConnStatus, type Protocol } from '../lib/api'
import { timeAgo, protocolLabel } from '../lib/format'
import { openEditor, refreshConnections, refreshStatuses, useApp, appStore } from '../App'
import { Button, Card, confirmDialog, cx, EmptyState, Input, Menu, MenuItem, PageHeader, ProtocolIcon, Segmented, Spinner, StatusDot, toast } from '../components/ui'
import { openSession, useTabs } from '../workspace/tabs'
import { discoveredToInput, NetworkScan } from '../components/NetworkScan'
import { webAddress } from '../workspace/web'
import { copyText } from '../lib/clipboard'

const statusText = (s?: ConnStatus) => !s ? 'Checking' : s.state === 'online' ? 'Online' : s.state === 'blocked' ? 'Not permitted' : 'Offline'
const statusTitle = (s?: ConnStatus) => !s ? 'Availability not checked yet'
  : s.state === 'online' ? `Service port answered${s.latency_ms !== undefined ? ` in ${s.latency_ms} ms` : ''}` : s.detail || ''

export async function toggleFavorite(c: Connection) {
  appStore.set((s) => ({ ...s, connections: s.connections.map((x) => x.id === c.id ? { ...x, is_favorite: !c.is_favorite } : x) }))
  try { await api.favorite(c.id, !c.is_favorite) } catch (e) { toast((e as Error).message, 'danger'); void refreshConnections() }
}

export async function deleteConnection(c: Connection) {
  const ok = await confirmDialog({ title: `Delete "${c.name}"?`, message: 'The connection and its stored credentials will be permanently removed. Session history is kept.', confirm: 'Delete', danger: true })
  if (!ok) return
  try { await api.deleteConnection(c.id); await refreshConnections(); toast('Connection deleted') } catch (e) { toast((e as Error).message, 'danger') }
}

export async function removePreview(c: Connection) {
  try {
    await api.deletePreview(c.id)
    appStore.set((s) => ({ ...s, connections: s.connections.map((x) => x.id === c.id ? { ...x, preview_at: 0 } : x) }))
    toast('Preview removed')
  } catch (e) { toast((e as Error).message, 'danger') }
}

const previewURL = (c: Connection) => `/api/connections/${c.id}/preview?v=${c.preview_at}`

function useLiveIds() {
  const { tabs } = useTabs()
  return new Set(tabs.filter((t) => t.ctrl.state.stage === 'connected').map((t) => t.ctrl.conn.id))
}

function Actions({ c }: { c: Connection }) {
  return (
    <Menu trigger={(open) => <Button variant="ghost" size="icon-sm" onClick={(e) => { e.stopPropagation(); open() }} aria-label="More actions"><MoreHorizontal className="h-4 w-4" /></Button>}>
      {(close) => (<>
        <MenuItem icon={<Pencil />} onClick={() => { close(); openEditor(c.id) }}>Edit</MenuItem>
        {c.protocol !== 'web'
          ? <MenuItem icon={<CopyPlus />} onClick={() => { close(); openSession(c, true) }}>Open another session</MenuItem>
          : c.web_host && <MenuItem icon={<Link2 />} onClick={() => { close(); void copyText(c.web_host!).then((ok) => toast(ok ? `Copied ${c.web_host}` : c.web_host!, ok ? 'ok' : 'info')) }}>Copy pass-through address</MenuItem>}
        {c.preview_at > 0 && <MenuItem icon={<ImageOff />} onClick={() => { close(); void removePreview(c) }}>Remove preview</MenuItem>}
        <MenuItem icon={<Trash2 />} danger onClick={() => { close(); void deleteConnection(c) }}>Delete</MenuItem>
      </>)}
    </Menu>
  )
}

/** compact: icon-only below the lg breakpoint (table rows). */
function ConnectButton({ c, live, compact }: { c: Connection; live: boolean; compact?: boolean }) {
  const web = c.protocol === 'web'
  const label = web || live ? 'Open' : 'Connect'
  return (
    <Button variant="primary" size="sm" onClick={() => openSession(c)} title={web ? 'Opens in a new tab' : label} aria-label={label}
      className={compact ? 'px-2 lg:px-3' : undefined}>
      {web ? <ExternalLink className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5 fill-current" />}
      <span className={compact ? 'hidden lg:inline' : undefined}>{label}</span>
    </Button>
  )
}

const TINT: Record<Protocol, string> = { ssh: '16 185 129', rdp: '14 165 233', vnc: '245 158 11', web: '139 92 246' }
const BIG_ICON: Record<Protocol, typeof Terminal> = { ssh: Terminal, rdp: Monitor, vnc: MonitorSmartphone, web: Globe }
const DEFAULT_PORT: Record<Protocol, number> = { ssh: 22, rdp: 3389, vnc: 5900, web: 443 }

/** What a card shows as the address line. */
const addressOf = (c: Connection) => c.protocol === 'web' ? webAddress(c) : `${c.hostname}${c.port !== DEFAULT_PORT[c.protocol] ? `:${c.port}` : ''}`

/** Card backdrop: the last screen preview, or a protocol-tinted placeholder. */
function CardBackdrop({ c }: { c: Connection }) {
  const [loaded, setLoaded] = useState(false)
  const [broken, setBroken] = useState(false)
  const Icon = BIG_ICON[c.protocol]
  const tint = TINT[c.protocol]
  const showImage = c.preview_at > 0 && !broken
  return (
    <div className="absolute inset-0 overflow-hidden">
      {/* placeholder sits underneath, so the image fades in over it */}
      <div className="absolute inset-0"
        style={{
          backgroundImage: `radial-gradient(120% 100% at 100% 0%, rgb(${tint} / 0.22), transparent 55%),
            radial-gradient(90% 90% at 0% 100%, rgb(${tint} / 0.08), transparent 70%),
            linear-gradient(rgb(var(--fg) / 0.035) 1px, transparent 1px), linear-gradient(90deg, rgb(var(--fg) / 0.035) 1px, transparent 1px)`,
          backgroundSize: 'auto, auto, 18px 18px, 18px 18px',
        }}>
        <Icon className="absolute -right-4 -top-5 h-32 w-32 -rotate-12" style={{ color: `rgb(${tint} / 0.13)` }} strokeWidth={1.25} />
      </div>
      {showImage && (
        <img key={c.preview_at} src={previewURL(c)} alt="" loading="lazy" decoding="async" draggable={false}
          onLoad={() => setLoaded(true)} onError={() => setBroken(true)}
          className={cx('absolute inset-0 h-full w-full object-cover transition-[opacity,transform] duration-700 ease-out group-hover:scale-[1.05]',
            c.protocol === 'ssh' ? 'object-left-top' : 'object-[50%_35%]', loaded ? 'opacity-100' : 'opacity-0')} />
      )}
      {/* fade the picture into the card */}
      <div className="absolute inset-0 bg-gradient-to-t from-surface from-[12%] via-surface/80 via-50% to-surface/0" />
      {showImage && <div className="absolute inset-x-0 top-0 h-14 bg-gradient-to-b from-black/35 to-transparent" />}
    </div>
  )
}

export function ConnectionCard({ c, status, live, compact }: { c: Connection; status?: ConnStatus; live: boolean; compact?: boolean }) {
  const hasPreview = c.preview_at > 0
  const statusLine = live ? 'In session' : statusText(status)
  return (
    <Card className="group relative flex flex-col overflow-hidden transition-[transform,box-shadow,border-color] duration-200 hover:-translate-y-0.5 hover:border-faint/40 hover:shadow-pop">
      <div className={cx('relative', compact ? 'h-28' : 'h-40')}>
        <CardBackdrop c={c} />
        <div className={cx('absolute flex items-start justify-between', compact ? 'inset-x-2.5 top-2.5' : 'inset-x-3 top-3')}>
          {live ? (
            <span className="inline-flex items-center gap-1.5 rounded-full bg-surface/80 px-2 py-0.5 text-2xs font-semibold text-accent shadow-sm backdrop-blur-md">
              <StatusDot state="active" />In session
            </span>
          ) : hasPreview ? (
            <span className="rounded-full bg-black/30 px-2 py-0.5 text-2xs font-medium text-white/85 opacity-0 backdrop-blur-md transition-opacity group-hover:opacity-100"
              title="Screen preview from your last session">{timeAgo(c.preview_at)}</span>
          ) : <span />}
          <button onClick={() => void toggleFavorite(c)} aria-label={c.is_favorite ? 'Remove from favorites' : 'Add to favorites'} aria-pressed={c.is_favorite}
            className={cx('rounded-full p-1.5 backdrop-blur-md transition-all',
              c.is_favorite ? 'bg-surface/80 text-warn shadow-sm' : 'bg-surface/60 text-muted opacity-0 hover:text-fg group-hover:opacity-100 focus-visible:opacity-100')}>
            <Star className={cx('h-3.5 w-3.5', c.is_favorite && 'fill-current')} />
          </button>
        </div>
        <div className={cx('absolute flex items-end', compact ? 'inset-x-3 bottom-1.5 gap-2.5' : 'inset-x-4 bottom-2 gap-3')}>
          <div className="shadow-sm"><ProtocolIcon protocol={c.protocol} size={compact ? 'sm' : 'md'} /></div>
          <div className="min-w-0 flex-1 pb-0.5">
            <div className={cx('truncate font-semibold tracking-tight', compact ? 'text-[13px]' : 'text-[15px]')} title={c.name}>{c.name}</div>
            <div className="truncate font-mono text-xs text-muted" title={addressOf(c)}>{addressOf(c)}</div>
          </div>
        </div>
      </div>
      {compact ? (
        <div className="mt-auto flex items-center justify-between gap-2 border-t border-line px-3 py-2">
          <div className="min-w-0 text-xs text-muted" title={statusTitle(status)}>
            <div className="flex items-center gap-1.5"><StatusDot state={live ? 'active' : status?.state || 'unknown'} className="shrink-0" /><span className="truncate">{statusLine}</span></div>
            <div className="truncate text-2xs text-faint">{c.last_connected_at ? timeAgo(c.last_connected_at) : 'Never connected'}</div>
          </div>
          <div className="flex shrink-0 items-center gap-0.5">
            <Actions c={c} />
            <ConnectButton c={c} live={live} />
          </div>
        </div>
      ) : (
      <div className="flex flex-1 flex-col px-4 pb-4">
        <div className="mb-4 mt-2 flex items-center gap-x-3 gap-y-1 text-xs text-muted">
          <span className="rounded bg-raised px-1.5 py-0.5 text-2xs font-semibold tracking-wide">{protocolLabel[c.protocol]}</span>
          {c.username && <span className="truncate">{c.username}</span>}
          {c.description && <span className="truncate text-faint" title={c.description}>{c.description}</span>}
        </div>
        <div className="mt-auto flex items-center justify-between border-t border-line pt-3">
          <div className="min-w-0 text-xs text-muted">
            <div className="flex items-center gap-1.5" title={statusTitle(status)}>
              <StatusDot state={live ? 'active' : status?.state || 'unknown'} />{statusLine}
            </div>
            <div className="mt-0.5 truncate text-2xs text-faint">{c.last_connected_at ? `Last used ${timeAgo(c.last_connected_at).toLowerCase()}` : 'Never connected'}</div>
          </div>
          <div className="flex items-center gap-1">
            <Actions c={c} />
            <ConnectButton c={c} live={live} />
          </div>
        </div>
      </div>
      )}
    </Card>
  )
}

function ConnectionTable({ list, statuses, live }: { list: Connection[]; statuses: Record<string, ConnStatus>; live: Set<number> }) {
  // Fixed layout: columns keep their widths and long names/addresses truncate
  // (full text on hover), so the actions column always stays on screen.
  // Lower-priority columns drop out as the window narrows.
  const cell = 'px-3 py-2'
  return (
    <Card>
      <table className="w-full table-fixed text-[13px]">
        <thead>
          <tr className="border-b border-line text-left text-xs text-muted">
            <th className={cx(cell, 'pl-4 font-medium')}>Name</th>
            <th className={cx(cell, 'hidden w-[30%] font-medium sm:table-cell')}>Address</th>
            <th className={cx(cell, 'hidden w-[13%] font-medium xl:table-cell')}>Username</th>
            <th className={cx(cell, 'w-[100px] font-medium sm:w-[116px]')}>Status</th>
            <th className={cx(cell, 'hidden w-[92px] font-medium lg:table-cell')}>Last used</th>
            <th className={cx(cell, 'w-[96px] pr-4 lg:w-[156px]')}><span className="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          {list.map((c) => {
            const addr = c.protocol === 'web' ? webAddress(c) : `${c.hostname}:${c.port}`
            const isLive = live.has(c.id)
            return (
              <tr key={c.id} className="group border-b border-line last:border-0 [&:hover>td]:bg-raised/50 [&:last-child>td:first-child]:rounded-bl-xl [&:last-child>td:last-child]:rounded-br-xl">
                <td className={cx(cell, 'pl-4')}>
                  <div className="flex min-w-0 items-center gap-2.5">
                    {c.preview_at > 0
                      ? <img src={previewURL(c)} alt="" loading="lazy" className="h-7 w-11 shrink-0 rounded-md border border-line object-cover object-top" />
                      : <ProtocolIcon protocol={c.protocol} size="sm" />}
                    <div className="min-w-0">
                      <div className="flex min-w-0 items-center gap-1.5">
                        <span className="truncate font-medium" title={c.name}>{c.name}</span>
                        <button onClick={() => void toggleFavorite(c)} aria-label={c.is_favorite ? 'Remove from favorites' : 'Add to favorites'}
                          className={cx('shrink-0', c.is_favorite ? 'text-warn' : 'text-faint opacity-0 group-hover:opacity-100 focus-visible:opacity-100')}>
                          <Star className={cx('h-3.5 w-3.5', c.is_favorite && 'fill-current')} />
                        </button>
                      </div>
                      <div className="truncate text-2xs font-semibold uppercase tracking-wide text-faint">{protocolLabel[c.protocol]}{c.username ? <span className="font-normal normal-case tracking-normal xl:hidden"> · {c.username}</span> : null}<span className="font-mono font-normal normal-case tracking-normal sm:hidden"> · {addr}</span></div>
                    </div>
                  </div>
                </td>
                <td className={cx(cell, 'hidden sm:table-cell')}><div className="truncate font-mono text-xs text-muted" title={addr}>{addr}</div></td>
                <td className={cx(cell, 'hidden xl:table-cell')}><div className="truncate text-muted" title={c.username}>{c.username || '-'}</div></td>
                <td className={cell}>
                  <span className="inline-flex max-w-full items-center gap-1.5 text-xs text-muted" title={statusTitle(statuses[c.id])}>
                    <StatusDot state={isLive ? 'active' : statuses[c.id]?.state || 'unknown'} className="shrink-0" />
                    <span className="truncate">{isLive ? 'In session' : statusText(statuses[c.id])}</span>
                  </span>
                </td>
                <td className={cx(cell, 'hidden truncate text-xs text-muted lg:table-cell')}>{timeAgo(c.last_connected_at)}</td>
                <td className={cx(cell, 'pr-4')}>
                  <div className="flex items-center justify-end gap-1">
                    <Actions c={c} />
                    <ConnectButton c={c} live={isLive} compact />
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </Card>
  )
}

export function ConnectionsPage({ favorites }: { favorites?: boolean }) {
  const { connections, statuses, loaded } = useApp()
  const live = useLiveIds()
  const [q, setQ] = useState('')
  const [view, setViewState] = useState<'cards' | 'list'>(() => (localStorage.getItem('rd.view') as any) || 'cards')
  const [checking, setChecking] = useState(false)
  const [scanOpen, setScanOpen] = useState(false)
  const setView = (v: 'cards' | 'list') => { localStorage.setItem('rd.view', v); setViewState(v) }

  const list = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return connections.filter((c) => (!favorites || c.is_favorite) &&
      (!needle || [c.name, c.hostname, c.protocol, c.username, c.description].some((v) => v.toLowerCase().includes(needle))))
  }, [connections, q, favorites])
  const base = favorites ? connections.filter((c) => c.is_favorite) : connections

  return (<>
    <PageHeader title={favorites ? 'Favorites' : 'My Connections'}
      description={favorites ? 'The computers you use most.' : 'Every computer you can reach from here.'}
      actions={<>
        <Button onClick={() => setScanOpen(true)}><Radar className="h-4 w-4" />Scan network</Button>
        <Button variant="primary" onClick={() => openEditor()}><Plus className="h-4 w-4" />New connection</Button>
      </>} />
    {scanOpen && <NetworkScan onClose={() => setScanOpen(false)} onPick={(d) => { setScanOpen(false); openEditor(null, discoveredToInput(d)) }} />}
    {!loaded ? <div className="flex justify-center py-16"><Spinner className="h-5 w-5" /></div>
      : base.length === 0 ? (
        favorites
          ? <EmptyState icon={<Star className="h-5 w-5" />} title="No favorites yet">Star a connection to keep it here for quick access.</EmptyState>
          : <EmptyState icon={<Server className="h-5 w-5" />} title="Add your first computer" action={<div className="flex gap-2">
                <Button onClick={() => setScanOpen(true)}><Radar className="h-4 w-4" />Scan network</Button>
                <Button variant="primary" onClick={() => openEditor()}><Plus className="h-4 w-4" />New connection</Button>
              </div>}>
              Connect to Linux servers over SSH, Windows PCs over RDP, and Linux desktops over VNC, all from this browser.
            </EmptyState>
      ) : (<>
        <div className="mb-4 flex flex-wrap items-center gap-2">
          <div className="relative min-w-[200px] flex-1 sm:max-w-xs">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
            <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search name, host, protocol, user" className="pl-8" aria-label="Search connections" />
          </div>
          <div className="ml-auto flex items-center gap-2">
            <Button variant="ghost" size="icon" title="Re-check availability" onClick={async () => { setChecking(true); await refreshStatuses(); setChecking(false) }}>
              <RefreshCw className={cx('h-4 w-4', checking && 'animate-spin')} />
            </Button>
            <Segmented value={view} onChange={setView} options={[
              { value: 'cards', label: <LayoutGrid className="h-4 w-4" />, title: 'Card view' }, { value: 'list', label: <List className="h-4 w-4" />, title: 'List view' }]} />
          </div>
        </div>
        {list.length === 0 ? <EmptyState icon={<Search className="h-5 w-5" />} title="No matches">Nothing matches "{q}".</EmptyState>
          : view === 'cards'
            ? <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">{list.map((c) => <ConnectionCard key={c.id} c={c} status={statuses[c.id]} live={live.has(c.id)} />)}</div>
            : <ConnectionTable list={list} statuses={statuses} live={live} />}
      </>)}
  </>)
}
