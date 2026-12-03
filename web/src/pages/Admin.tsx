import { useCallback, useEffect, useState } from 'react'
import { Activity, Cpu, Database, Link2, Lock, MonitorPlay, Plus, RefreshCw, Router, Settings2, Shield, Trash2, Unlock, Users, X } from 'lucide-react'
import { api, ApiError, type LiveSession, type Settings, type User } from '../lib/api'
import { bytes, duration, timeAgo } from '../lib/format'
import { useApp } from '../App'
import { Alert, Badge, Button, Card, confirmDialog, cx, Field, Input, Modal, PageHeader, ProtocolIcon, Segmented, Select, Spinner, StatusDot, Switch, Textarea, toast } from '../components/ui'
import { EventList } from './Activity'
import { copyText } from '../lib/clipboard'

type Tab = 'users' | 'sessions' | 'policy' | 'health' | 'audit'
type AdminUser = User & { active_sessions: number; connections: number }

export function AdminPage() {
  const [tab, setTab] = useState<Tab>('users')
  return (<>
    <PageHeader title="Administration" description="Accounts, sessions, network policy and service health." />
    <div className="mb-5 overflow-x-auto">
      <Segmented value={tab} onChange={setTab} options={[
        { value: 'users', label: <><Users className="h-3.5 w-3.5" />Users</> },
        { value: 'sessions', label: <><MonitorPlay className="h-3.5 w-3.5" />Sessions</> },
        { value: 'policy', label: <><Settings2 className="h-3.5 w-3.5" />Policy</> },
        { value: 'health', label: <><Activity className="h-3.5 w-3.5" />Health</> },
        { value: 'audit', label: <><Shield className="h-3.5 w-3.5" />Audit</> },
      ]} />
    </div>
    {tab === 'users' && <UsersTab />}
    {tab === 'sessions' && <SessionsTab />}
    {tab === 'policy' && <PolicyTab />}
    {tab === 'health' && <HealthTab />}
    {tab === 'audit' && <EventList load={loadAudit} showUser />}
  </>)
}
const loadAudit = (before: number) => api.admin.audit(before)

// ---------- users ----------
function UsersTab() {
  const { user: me } = useApp()
  const [users, setUsers] = useState<AdminUser[] | null>(null)
  const [creating, setCreating] = useState(false)
  const [editing, setEditing] = useState<AdminUser | null>(null)
  const [link, setLink] = useState<{ user: string; url: string } | null>(null)
  const load = useCallback(() => { api.admin.users().then((r) => setUsers(r.users)).catch((e) => toast(e.message, 'danger')) }, [])
  useEffect(load, [load])

  const patch = async (u: AdminUser, p: Record<string, unknown>, msg: string) => {
    try { await api.admin.updateUser(u.id, p); toast(msg); load() } catch (e) { toast((e as Error).message, 'danger') }
  }
  if (!users) return <div className="flex justify-center py-16"><Spinner className="h-5 w-5" /></div>
  const now = Date.now() / 1000
  return (<>
    <div className="mb-3 flex justify-end"><Button variant="primary" onClick={() => setCreating(true)}><Plus className="h-4 w-4" />Add user</Button></div>
    <Card className="overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-[13px]">
          <thead><tr className="border-b border-line text-left text-xs text-muted">
            <th className="px-4 py-2.5 font-medium">User</th><th className="px-3 py-2.5 font-medium">Role</th><th className="px-3 py-2.5 font-medium">Status</th>
            <th className="hidden px-3 py-2.5 font-medium md:table-cell">Connections</th><th className="hidden px-3 py-2.5 font-medium md:table-cell">Last sign-in</th><th className="px-4 py-2.5" />
          </tr></thead>
          <tbody>
            {users.map((u) => (
              <tr key={u.id} className="border-b border-line last:border-0 hover:bg-raised/50">
                <td className="px-4 py-2.5"><div className="font-medium">{u.username}{u.id === me!.id && <span className="ml-1.5 text-xs font-normal text-faint">(you)</span>}</div><div className="text-xs text-muted">{u.email}</div></td>
                <td className="px-3 py-2.5">{u.role === 'admin' ? <Badge tone="accent">Admin</Badge> : <Badge>User</Badge>}</td>
                <td className="px-3 py-2.5">
                  <div className="flex flex-wrap gap-1">
                    {u.is_active ? <Badge tone="ok">Active</Badge> : <Badge tone="danger">Disabled</Badge>}
                    {u.locked_until > now && <Badge tone="warn">Locked</Badge>}
                    {u.mfa_enabled && <Badge>2FA</Badge>}
                    {u.active_sessions > 0 && <Badge tone="accent">{u.active_sessions} live</Badge>}
                  </div>
                </td>
                <td className="hidden px-3 py-2.5 text-muted md:table-cell">{u.connections}{u.max_sessions !== null && <span className="text-xs text-faint"> · limit {u.max_sessions}</span>}</td>
                <td className="hidden whitespace-nowrap px-3 py-2.5 text-xs text-muted md:table-cell">{timeAgo(u.last_login_at)}</td>
                <td className="px-4 py-2">
                  <div className="flex justify-end gap-1">
                    {u.locked_until > now && <Button size="icon-sm" variant="ghost" title="Unlock" onClick={() => void patch(u, { unlock: true }, 'Account unlocked')}><Unlock className="h-3.5 w-3.5" /></Button>}
                    <Button size="icon-sm" variant="ghost" title="Issue password reset link" onClick={async () => {
                      try { const r = await api.admin.resetLink(u.id); setLink({ user: u.username, url: r.url }) } catch (e) { toast((e as Error).message, 'danger') }
                    }}><Link2 className="h-3.5 w-3.5" /></Button>
                    <Button size="sm" variant="ghost" onClick={() => setEditing(u)}>Manage</Button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
    {creating && <CreateUser onClose={() => setCreating(false)} onDone={() => { setCreating(false); load() }} />}
    {editing && <EditUser u={editing} self={editing.id === me!.id} onClose={() => setEditing(null)} onDone={() => { setEditing(null); load() }} />}
    <Modal open={!!link} onClose={() => setLink(null)} title={`Reset link for ${link?.user}`} description="Single use, valid for 24 hours. Send it to the user over a trusted channel.">
      <Textarea readOnly rows={3} value={link?.url || ''} className="font-mono text-xs" onFocus={(e) => e.target.select()} />
      <div className="mt-3 flex justify-end gap-2">
        <Button onClick={() => void copyText(link!.url).then((ok) => toast(ok ? 'Link copied' : 'Select the link and copy it manually.', ok ? 'ok' : 'info'))}>Copy link</Button>
        <Button variant="primary" onClick={() => setLink(null)}>Done</Button>
      </div>
    </Modal>
  </>)
}

function CreateUser({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const [f, setF] = useState({ email: '', username: '', password: '', role: 'user' })
  const [fields, setFields] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState(false)
  const submit = async () => {
    setBusy(true); setFields({})
    try { await api.admin.createUser(f); toast(`Created ${f.username}`); onDone() }
    catch (err) { const e = err as ApiError; setFields(e.fields); if (!Object.keys(e.fields).length) toast(e.message, 'danger') } finally { setBusy(false) }
  }
  return (
    <Modal open onClose={onClose} title="Add user" footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} onClick={submit}>Create user</Button></>}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void submit() }}>
        <Field label="Username" error={fields.username}><Input value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} invalid={!!fields.username} /></Field>
        <Field label="Email" error={fields.email}><Input type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} invalid={!!fields.email} /></Field>
        <Field label="Initial password" error={fields.password} hint="At least 10 characters. Share it securely; the user can change it in Account Settings.">
          <Input type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} invalid={!!fields.password} />
        </Field>
        <Field label="Role"><Select value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}><option value="user">User</option><option value="admin">Administrator</option></Select></Field>
        <button type="submit" className="hidden" />
      </form>
    </Modal>
  )
}

function EditUser({ u, self, onClose, onDone }: { u: AdminUser; self: boolean; onClose: () => void; onDone: () => void }) {
  const [role, setRole] = useState(u.role)
  const [active, setActive] = useState(u.is_active)
  const [limit, setLimit] = useState(u.max_sessions === null ? '' : String(u.max_sessions))
  const [busy, setBusy] = useState(false)
  const save = async () => {
    setBusy(true)
    try {
      await api.admin.updateUser(u.id, { role, is_active: active, ...(limit === '' ? { clear_max_sessions: true } : { max_sessions: Number(limit) }) })
      toast('User updated'); onDone()
    } catch (e) { toast((e as Error).message, 'danger') } finally { setBusy(false) }
  }
  return (
    <Modal open onClose={onClose} title={`Manage ${u.username}`} description={u.email}
      footer={<>
        {!self && <Button variant="ghost" className="mr-auto text-danger hover:text-danger" onClick={async () => {
          if (!(await confirmDialog({ title: `Delete ${u.username}?`, message: `This permanently deletes the account, its ${u.connections} connection(s) and stored credentials, and ends any live sessions.`, confirm: 'Delete user', danger: true }))) return
          try { await api.admin.deleteUser(u.id); toast('User deleted'); onDone() } catch (e) { toast((e as Error).message, 'danger') }
        }}><Trash2 className="h-4 w-4" />Delete</Button>}
        <Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} onClick={save}>Save</Button>
      </>}>
      <div className="space-y-5">
        <Field label="Role"><Select value={role} disabled={self} onChange={(e) => setRole(e.target.value as any)}><option value="user">User</option><option value="admin">Administrator</option></Select></Field>
        <Switch checked={active} disabled={self} onChange={setActive} label="Account enabled" description="Disabling signs the user out and ends their sessions immediately." />
        <Field label="Simultaneous session limit" hint="Leave empty to use the global default.">
          <Input type="number" min={0} max={100} value={limit} onChange={(e) => setLimit(e.target.value)} className="max-w-[140px]" placeholder="Default" />
        </Field>
        {u.mfa_enabled && (
          <div className="flex items-center justify-between rounded-lg border border-line px-3 py-2.5">
            <div className="text-[13px]"><div className="font-medium">Two-factor authentication</div><div className="text-xs text-muted">Reset if the user lost their device.</div></div>
            <Button size="sm" onClick={async () => { await api.admin.updateUser(u.id, { reset_mfa: true }); toast('Two-factor reset'); onDone() }}>Reset</Button>
          </div>
        )}
        {self && <p className="text-xs text-muted">You cannot change your own role or disable your own account.</p>}
      </div>
    </Modal>
  )
}

// ---------- sessions ----------
function SessionsTab() {
  const [data, setData] = useState<{ active: LiveSession[]; history: any[] } | null>(null)
  const load = useCallback(() => { api.admin.sessions().then(setData).catch((e) => toast(e.message, 'danger')) }, [])
  useEffect(() => { load(); const t = setInterval(load, 15000); return () => clearInterval(t) }, [load])
  if (!data) return <div className="flex justify-center py-16"><Spinner className="h-5 w-5" /></div>
  return (<>
    <div className="mb-2 flex items-center justify-between">
      <h2 className="text-sm font-semibold">Active sessions <span className="font-normal text-muted">({data.active.length})</span></h2>
      <Button size="icon-sm" variant="ghost" title="Refresh" onClick={load}><RefreshCw className="h-3.5 w-3.5" /></Button>
    </div>
    <Card className="mb-6 divide-y divide-line">
      {data.active.length === 0 && <div className="px-4 py-6 text-center text-[13px] text-muted">No active sessions.</div>}
      {data.active.map((s) => (
        <div key={s.id} className="flex items-center gap-3 px-4 py-3">
          <ProtocolIcon protocol={s.protocol} size="sm" />
          <div className="min-w-0 flex-1">
            <div className="truncate text-[13px]"><span className="font-medium">{s.username}</span> <span className="text-muted">→ {s.connection_name}</span> <span className="font-mono text-xs text-faint">{s.host}</span></div>
            <div className="text-xs text-muted">{s.stage} · {duration(Date.now() / 1000 - s.started_at)} · idle {duration(Date.now() / 1000 - s.last_activity_at)} · {s.attached ? 'browser attached' : 'detached (held)'} · {s.source_ip}</div>
          </div>
          <Button size="sm" variant="ghost" className="hover:text-danger" onClick={async () => {
            if (!(await confirmDialog({ title: 'Terminate session?', message: `${s.username}'s session to ${s.connection_name} will be closed immediately.`, confirm: 'Terminate', danger: true }))) return
            try { await api.admin.terminate(s.id); toast('Session terminated'); load() } catch (e) { toast((e as Error).message, 'danger') }
          }}><X className="h-3.5 w-3.5" />Terminate</Button>
        </div>
      ))}
    </Card>
    <h2 className="mb-2 text-sm font-semibold">Recent history</h2>
    <Card className="overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-[13px]">
          <thead><tr className="border-b border-line text-left text-xs text-muted"><th className="px-4 py-2 font-medium">User</th><th className="px-3 py-2 font-medium">Connection</th><th className="px-3 py-2 font-medium">Started</th><th className="px-3 py-2 font-medium">Outcome</th></tr></thead>
          <tbody>
            {data.history.map((r) => (
              <tr key={r.id} className="border-b border-line last:border-0">
                <td className="px-4 py-2">{r.username}</td>
                <td className="px-3 py-2"><span className="inline-flex items-center gap-2"><ProtocolIcon protocol={r.protocol} size="sm" />{r.connection_name}</span></td>
                <td className="whitespace-nowrap px-3 py-2 text-xs text-muted">{timeAgo(r.started_at)}</td>
                <td className="px-3 py-2 text-xs">{!r.ended_at ? <Badge tone="accent">Active</Badge> : <span className={r.status === 'failed' ? 'text-danger' : 'text-muted'}>{r.disconnect_reason || r.status}</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  </>)
}

// ---------- policy ----------
function PolicyTab() {
  const [s, setS] = useState<Settings | null>(null)
  const [dest, setDest] = useState('')
  const [ports, setPorts] = useState('')
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  useEffect(() => { api.admin.settings().then((r) => { setS(r.settings); setDest(r.settings.allowed_destinations.join('\n')); setPorts(r.settings.allowed_ports.join(', ')) }) }, [])
  if (!s) return <div className="flex justify-center py-16"><Spinner className="h-5 w-5" /></div>
  const num = (k: keyof Settings) => (e: React.ChangeEvent<HTMLInputElement>) => setS({ ...s, [k]: Number(e.target.value) })
  const save = async () => {
    setBusy(true); setErr('')
    try {
      const r = await api.admin.saveSettings({ ...s, allowed_destinations: dest.split(/[\n,]+/).map((x) => x.trim()).filter(Boolean), allowed_ports: ports.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean) })
      setS(r.settings); setDest(r.settings.allowed_destinations.join('\n')); setPorts(r.settings.allowed_ports.join(', ')); toast('Policy saved')
    } catch (e) { setErr((e as Error).message) } finally { setBusy(false) }
  }
  return (
    <div className="space-y-4">
      {err && <Alert>{err}</Alert>}
      <Card className="space-y-5 p-5">
        <div><h2 className="flex items-center gap-2 text-sm font-semibold"><Router className="h-4 w-4 text-muted" />Destination allowlist</h2>
          <p className="mt-1 text-xs text-muted">The gateway only connects to these destinations, so it cannot be used as an open proxy. Applies to every user.</p></div>
        <div className="grid gap-4 md:grid-cols-2">
          <Field label="Allowed hosts and networks" hint="One per line: IP address, CIDR range (10.0.0.0/8), hostname, or *.example.com. Loopback and link-local addresses need an explicit IP or CIDR entry.">
            <Textarea rows={6} value={dest} onChange={(e) => setDest(e.target.value)} className="font-mono text-xs" spellCheck={false} />
          </Field>
          <Field label="Permitted ports" hint="Comma separated; ranges allowed (5900-5999).">
            <Input value={ports} onChange={(e) => setPorts(e.target.value)} className="font-mono text-xs" spellCheck={false} />
          </Field>
        </div>
      </Card>
      <Card className="space-y-5 p-5">
        <h2 className="flex items-center gap-2 text-sm font-semibold"><Lock className="h-4 w-4 text-muted" />Limits and timeouts</h2>
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <Field label="Connection timeout (seconds)" hint="3-120"><Input type="number" value={s.connect_timeout_sec} onChange={num('connect_timeout_sec')} /></Field>
          <Field label="Idle timeout (minutes)" hint="0 disables"><Input type="number" value={s.idle_timeout_min} onChange={num('idle_timeout_min')} /></Field>
          <Field label="SSH reconnect window (seconds)" hint="How long a dropped SSH session is held for the browser to come back"><Input type="number" value={s.session_hold_sec} onChange={num('session_hold_sec')} /></Field>
          <Field label="Sessions per user" hint="Default; can be overridden per user"><Input type="number" value={s.max_sessions_per_user} onChange={num('max_sessions_per_user')} /></Field>
          <Field label="Sessions server-wide"><Input type="number" value={s.max_sessions_global} onChange={num('max_sessions_global')} /></Field>
        </div>
      </Card>
      <Card className="p-5">
        <div className="space-y-5">
          <Switch checked={s.registration_enabled} onChange={(v) => setS({ ...s, registration_enabled: v })} label="Allow self-registration"
            description="When off, only administrators can create accounts." />
          <Switch checked={s.scan_enabled} onChange={(v) => setS({ ...s, scan_enabled: v })} label="Allow network scanning"
            description="Users can look for SSH, RDP and VNC services on ranges inside the allowed destinations (at most 1,024 addresses per scan). Every scan is audited." />
        </div>
      </Card>
      <div className="flex justify-end"><Button variant="primary" loading={busy} onClick={save}>Save policy</Button></div>
    </div>
  )
}

// ---------- health ----------
function HealthTab() {
  const [h, setH] = useState<any>(null)
  const load = useCallback(() => { api.admin.health().then(setH).catch((e) => toast(e.message, 'danger')) }, [])
  useEffect(() => { load(); const t = setInterval(load, 10000); return () => clearInterval(t) }, [load])
  if (!h) return <div className="flex justify-center py-16"><Spinner className="h-5 w-5" /></div>
  const m = h.metrics
  const Row = ({ k, v }: { k: string; v: React.ReactNode }) => <div className="flex justify-between gap-3 py-1 text-[13px]"><span className="text-muted">{k}</span><span className="text-right font-mono text-xs">{v}</span></div>
  const Box = ({ icon, title, ok, children }: { icon: React.ReactNode; title: string; ok?: boolean; children: React.ReactNode }) => (
    <Card className="p-4">
      <div className="mb-2 flex items-center gap-2 text-sm font-semibold"><span className="text-muted [&>svg]:h-4 [&>svg]:w-4">{icon}</span>{title}
        {ok !== undefined && <span className={cx('ml-auto inline-flex items-center gap-1.5 text-xs font-medium', ok ? 'text-ok' : 'text-danger')}><StatusDot state={ok ? 'online' : 'offline'} />{ok ? 'Healthy' : 'Unavailable'}</span>}
      </div>
      <div className="divide-y divide-line/60">{children}</div>
    </Card>
  )
  return (
    <div className="grid gap-4 md:grid-cols-2">
      <Box icon={<Router />} title="Gateway (guacd)" ok={h.gateway.ok}>
        <Row k="Address" v={h.gateway.address} /><Row k="Status" v={h.gateway.detail} /><Row k="Connect latency" v={`${h.gateway.latency_ms} ms`} />
      </Box>
      <Box icon={<Database />} title="Database" ok={h.database.ok}>
        <Row k="Query latency" v={`${h.database.latency_ms} ms`} /><Row k="Size" v={bytes(h.database.size_bytes)} /><Row k="Password reset email" v={h.email_reset_enabled ? 'configured' : 'not configured'} />
      </Box>
      <Box icon={<Cpu />} title="Application">
        <Row k="Version" v={h.app.version} /><Row k="Uptime" v={duration(h.app.uptime_sec)} /><Row k="CPU time" v={`${h.app.cpu_seconds.toFixed(1)} s (${h.app.cpus} cores)`} />
        <Row k="Memory (heap / reserved)" v={`${bytes(h.app.heap_bytes)} / ${bytes(h.app.memory_bytes)}`} /><Row k="Goroutines" v={h.app.goroutines} />
      </Box>
      <Box icon={<MonitorPlay />} title="Sessions (since start)">
        <Row k="Active now" v={`${h.sessions.active}${Object.keys(h.sessions.by_protocol).length ? ' (' + Object.entries(h.sessions.by_protocol).map(([k, v]) => `${k} ${v}`).join(', ') + ')' : ''}`} />
        <Row k="Started / established / failed" v={`${m.sessions_started} / ${m.sessions_established} / ${m.sessions_failed}`} />
        <Row k="Average time to establish" v={m.avg_init_ms ? `${(m.avg_init_ms / 1000).toFixed(2)} s` : '-'} />
        <Row k="Gateway failures" v={m.gateway_failures} /><Row k="Browser connection interruptions" v={m.transport_interruptions} />
        <Row k="Reconnect success" v={m.resume_attempts ? `${m.resume_successes}/${m.resume_attempts} (${Math.round(m.resume_success_rate * 100)}%)` : '-'} />
        {Object.keys(m.failures_by_category).length > 0 && <Row k="Failures by cause" v={Object.entries(m.failures_by_category).map(([k, v]) => `${k}: ${v}`).join(', ')} />}
      </Box>
    </div>
  )
}
