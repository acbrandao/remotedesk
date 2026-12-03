// "Find computers on the network": scans a range from the RemoteDesk server
// for SSH, RDP and VNC services and offers each one as a new connection.
import { useEffect, useRef, useState } from 'react'
import { CheckCircle2, CircleHelp, Play, Plus, Radar, RotateCw, Search, Square } from 'lucide-react'
import { api, ApiError, type ConnectionInput, type Discovered, type Protocol, type ScanJob } from '../lib/api'
import { protocolLabel } from '../lib/format'
import { useApp } from '../App'
import { openSession } from '../workspace/tabs'
import { Alert, Button, cx, Field, Input, Modal, ProtocolIcon, Spinner } from './ui'

const ALL: Protocol[] = ['ssh', 'rdp', 'vnc']

/** Turns a discovered service into new-connection form values. */
export function discoveredToInput(e: Discovered): Partial<ConnectionInput> {
  const short = e.hostname ? e.hostname.split('.')[0] : ''
  return { protocol: e.protocol, hostname: e.ip, port: e.port, name: short || `${protocolLabel[e.protocol]} ${e.ip}` }
}

export function NetworkScan({ onPick, onClose }: { onPick: (e: Discovered) => void; onClose: () => void }) {
  const { connections } = useApp()
  const [range, setRange] = useState(() => localStorage.getItem('rd.scanRange') || '')
  const [protocols, setProtocols] = useState<Protocol[]>(ALL)
  const [meta, setMeta] = useState<{ enabled: boolean; suggestions: string[]; max_hosts: number; ports: Record<Protocol, number[]> } | null>(null)
  const [job, setJob] = useState<ScanJob | null>(null)
  const [error, setError] = useState('')
  const [starting, setStarting] = useState(false)
  const jobRef = useRef<ScanJob | null>(null)
  jobRef.current = job

  useEffect(() => {
    api.scan.suggest().then((m) => {
      setMeta(m)
      setRange((r) => r || m.suggestions[0] || '')
    }).catch((e) => setError(e.message))
    // Stop a running scan if the dialog closes.
    return () => { const j = jobRef.current; if (j?.state === 'running') void api.scan.cancel(j.id).catch(() => {}) }
  }, [])

  useEffect(() => {
    if (job?.state !== 'running') return
    const t = setTimeout(() => { api.scan.get(job.id).then(setJob).catch((e) => setError(e.message)) }, 700)
    return () => clearTimeout(t)
  }, [job])

  const start = async (e?: React.FormEvent) => {
    e?.preventDefault()
    if (starting || job?.state === 'running') return
    setStarting(true); setError('')
    try {
      localStorage.setItem('rd.scanRange', range.trim())
      setJob(await api.scan.start(range, protocols))
    } catch (err) {
      const a = err as ApiError
      setError(a.fields?.range || a.message)
    } finally { setStarting(false) }
  }

  const running = job?.state === 'running'
  const pct = job && job.total ? Math.round((job.done / job.total) * 100) : 0
  const found = job?.found || []
  const hosts = new Set(found.map((f) => f.ip)).size
  const existing = (e: Discovered) => connections.find((c) => c.hostname === e.ip && c.port === e.port && c.protocol === e.protocol)
  const toggle = (p: Protocol) => setProtocols((cur) => cur.includes(p) ? cur.filter((x) => x !== p) : [...cur, p])

  return (
    <Modal open onClose={onClose} width="max-w-2xl" title="Find computers on your network"
      description="Looks for SSH, RDP and VNC services, as seen from the RemoteDesk server.">
      {meta && !meta.enabled ? (
        <Alert tone="info" title="Network scanning is turned off">An administrator has disabled scanning. You can still add connections by address.</Alert>
      ) : (
        <form onSubmit={start} className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-[1fr_auto] sm:items-end">
            <Field label="Network range" hint={`CIDR (192.168.1.0/24), range (192.168.1.10-60) or one address. Up to ${meta?.max_hosts ?? 1024} addresses.`}>
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-faint" />
                <Input value={range} onChange={(e) => setRange(e.target.value)} placeholder="192.168.1.0/24" className="pl-8 font-mono text-[13px]"
                  spellCheck={false} autoCapitalize="off" disabled={running} invalid={!!error} />
              </div>
            </Field>
            <div className="sm:pb-[22px]">
              {running
                ? <Button type="button" onClick={() => job && void api.scan.cancel(job.id).then(() => api.scan.get(job.id)).then(setJob)}><Square className="h-3.5 w-3.5 fill-current" />Stop</Button>
                : <Button type="submit" variant="primary" loading={starting} disabled={!range.trim() || !protocols.length}>
                    {job ? <RotateCw className="h-4 w-4" /> : <Radar className="h-4 w-4" />}{job ? 'Scan again' : 'Scan'}
                  </Button>}
            </div>
          </div>
          {meta && meta.suggestions.length > 0 && !running && (
            <div className="-mt-2 flex flex-wrap items-center gap-1.5 text-xs text-muted">
              Suggested:
              {meta.suggestions.map((s) => (
                <button key={s} type="button" onClick={() => setRange(s)}
                  className={cx('rounded-md border px-2 py-0.5 font-mono transition-colors', s === range.trim() ? 'border-accent/50 bg-accent/10 text-accent' : 'border-line hover:bg-raised hover:text-fg')}>{s}</button>
              ))}
            </div>
          )}
          <div className="flex flex-wrap gap-2" role="group" aria-label="Protocols to look for">
            {ALL.map((p) => (
              <button key={p} type="button" aria-pressed={protocols.includes(p)} disabled={running} onClick={() => toggle(p)}
                className={cx('flex items-center gap-2 rounded-lg border py-1.5 pl-1.5 pr-3 text-[13px] transition-colors disabled:opacity-60',
                  protocols.includes(p) ? 'border-accent/50 bg-accent/[0.06]' : 'border-line opacity-60 hover:opacity-100')}>
                <ProtocolIcon protocol={p} size="sm" />
                <span className="font-medium">{protocolLabel[p]}</span>
                <span className="font-mono text-2xs text-muted">{(meta?.ports[p] || []).join(', ')}</span>
              </button>
            ))}
          </div>
          {error && <Alert>{error}</Alert>}
        </form>
      )}

      {job && (
        <div className="mt-5">
          <div className="mb-2 flex items-center justify-between text-xs text-muted">
            <span>
              {running ? <>Scanning {job.addresses} address{job.addresses === 1 ? '' : 'es'}...</>
                : job.state === 'cancelled' ? 'Scan stopped.'
                : <>Found {found.length} service{found.length === 1 ? '' : 's'} on {hosts} computer{hosts === 1 ? '' : 's'} in {Math.max(1, job.finished_at - job.started_at)}s.</>}
            </span>
            <span className="tabular-nums">{job.done}/{job.total}</span>
          </div>
          <div className="h-1 overflow-hidden rounded-full bg-raised">
            <div className={cx('h-full rounded-full transition-[width] duration-500', running ? 'bg-accent' : 'bg-ok')} style={{ width: `${running ? pct : 100}%` }} />
          </div>
          {job.skipped > 0 && (
            <p className="mt-2 text-xs text-muted">{job.skipped} address/port combination{job.skipped === 1 ? ' was' : 's were'} skipped because {job.skipped === 1 ? 'it is' : 'they are'} outside the administrator's allowed destinations.</p>
          )}

          <div className="mt-3 divide-y divide-line rounded-xl border border-line">
            {found.length === 0 ? (
              <div className="flex flex-col items-center px-4 py-8 text-center text-[13px] text-muted">
                {running ? <><Spinner className="mb-2 h-5 w-5" />Listening for answers...</> : <>
                  <div className="font-medium text-fg">Nothing answered on these ports</div>
                  <div className="mt-1 max-w-sm text-xs">Check the range, and that the computers are switched on and their firewalls allow these ports from the RemoteDesk server.</div>
                </>}
              </div>
            ) : found.map((e) => {
              const saved = existing(e)
              return (
                <div key={`${e.ip}:${e.port}`} className="flex items-center gap-3 px-3 py-2.5 animate-fade-in">
                  <ProtocolIcon protocol={e.protocol} size="sm" />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 text-[13px]">
                      <span className="font-mono font-medium">{e.ip}<span className="text-faint">:{e.port}</span></span>
                      {e.hostname && <span className="truncate text-muted">{e.hostname}</span>}
                    </div>
                    <div className="flex items-center gap-1 truncate text-xs text-muted" title={e.banner}>
                      {e.verified ? <CheckCircle2 className="h-3 w-3 shrink-0 text-ok" /> : <CircleHelp className="h-3 w-3 shrink-0 text-warn" />}
                      <span className="truncate">{e.verified ? `${protocolLabel[e.protocol]} · ${e.banner}` : e.banner}</span>
                      <span className="shrink-0 text-faint">· {e.latency_ms} ms</span>
                    </div>
                  </div>
                  {saved ? (
                    <Button size="sm" onClick={() => { onClose(); openSession(saved) }} title={`Saved as "${saved.name}"`}><Play className="h-3.5 w-3.5 fill-current" />Connect</Button>
                  ) : (
                    <Button size="sm" variant="primary" onClick={() => onPick(e)}><Plus className="h-3.5 w-3.5" />Set up</Button>
                  )}
                </div>
              )
            })}
          </div>
        </div>
      )}
      {!job && meta?.enabled !== false && (
        <p className="mt-5 text-xs text-muted">The scan only checks addresses and ports your administrator allows, and only from the RemoteDesk server; your own computer is not involved.</p>
      )}
    </Modal>
  )
}
