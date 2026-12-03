// Create / edit a connection. Fields are progressive: only what the chosen
// protocol needs is shown, with advanced options tucked away.
import { useState } from 'react'
import { CheckCircle2, ChevronRight, MinusCircle, PlugZap, Radar, Star, XCircle } from 'lucide-react'
import { api, ApiError, type Connection, type ConnectionInput, type Protocol, type TestResult } from '../lib/api'
import { explain } from '../lib/errors'
import { refreshConnections, refreshStatuses } from '../App'
import { openSession } from '../workspace/tabs'
import { openPendingWindow, openWebConnection, parseWebAddress, webAddress } from '../workspace/web'
import { Alert, Button, cx, Field, Input, Modal, ProtocolIcon, Segmented, Select, Switch, Textarea, toast } from './ui'
import { discoveredToInput, NetworkScan } from './NetworkScan'

const PORTS: Record<Protocol, number> = { ssh: 22, rdp: 3389, vnc: 5900, web: 443 }
const PROTOCOLS: { value: Protocol; title: string; sub: string }[] = [
  { value: 'ssh', title: 'SSH', sub: 'Terminal' },
  { value: 'rdp', title: 'RDP', sub: 'Windows desktop' },
  { value: 'vnc', title: 'VNC', sub: 'Linux desktop' },
  { value: 'web', title: 'Web', sub: 'HTTP/S panel' },
]
// One switch for the common RDP visual options.
const PERF: Record<string, Record<string, boolean>> = {
  fast: { enable_wallpaper: false, enable_font_smoothing: false, enable_theming: false, enable_full_window_drag: false, enable_desktop_composition: false, enable_menu_animations: false },
  balanced: { enable_wallpaper: false, enable_font_smoothing: true, enable_theming: true, enable_full_window_drag: false, enable_desktop_composition: false, enable_menu_animations: false },
  best: { enable_wallpaper: true, enable_font_smoothing: true, enable_theming: true, enable_full_window_drag: true, enable_desktop_composition: true, enable_menu_animations: true },
}

function defaultOptions(p: Protocol): Record<string, any> {
  return p === 'ssh' ? { auth_method: 'password' }
    : p === 'rdp' ? { security: 'any', ignore_cert: true, performance: 'balanced', ...PERF.balanced }
    : p === 'web' ? { scheme: 'https', path: '/', ignore_cert: true }
    : {}
}

export function ConnectionForm({ connection, initial, onClose }: { connection: Connection | null; initial?: Partial<ConnectionInput>; onClose: () => void }) {
  const editing = !!connection
  const [f, setF] = useState<ConnectionInput>(() => connection ? {
    name: connection.name, description: connection.description, protocol: connection.protocol, hostname: connection.hostname,
    port: connection.port, username: connection.username, options: { ...connection.options }, is_favorite: connection.is_favorite,
  } : {
    name: '', description: '', protocol: 'ssh', hostname: '', port: 22, username: '', is_favorite: false, ...initial,
    options: defaultOptions(initial?.protocol || 'ssh'),
  })
  const [scanOpen, setScanOpen] = useState(false)
  // Web connections are edited as one address (https://host:port/path).
  const [webAddr, setWebAddr] = useState(() => connection?.protocol === 'web' ? webAddress(connection) : '')
  const [password, setPassword] = useState('')
  const [privateKey, setPrivateKey] = useState('')
  const [passphrase, setPassphrase] = useState('')
  const [clearPassword, setClearPassword] = useState(false)
  const [fields, setFields] = useState<Record<string, string>>({})
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)
  const [test, setTest] = useState<TestResult | null>(null)
  const [advanced, setAdvanced] = useState(false)

  const opt = (k: string, def?: any) => f.options[k] ?? def
  const setOpt = (k: string, v: any) => setF((p) => ({ ...p, options: { ...p.options, [k]: v } }))
  const set = <K extends keyof ConnectionInput>(k: K, v: ConnectionInput[K]) => setF((p) => ({ ...p, [k]: v }))

  const changeProtocol = (p: Protocol) => {
    setF((prev) => ({
      ...prev, protocol: p,
      port: prev.port === PORTS[prev.protocol] ? PORTS[p] : prev.port,
      options: defaultOptions(p),
    }))
    setTest(null); setFields({})
  }

  const payload = (): ConnectionInput => {
    if (f.protocol === 'web') {
      const a = parseWebAddress(webAddr)
      return { ...f, hostname: a?.hostname ?? webAddr.trim(), port: a?.port ?? 443, username: '',
        options: { ...f.options, scheme: a?.scheme ?? 'https', path: a?.path ?? '/' } }
    }
    return basePayload()
  }
  const basePayload = (): ConnectionInput => ({
    ...f, port: Number(f.port) || PORTS[f.protocol],
    password: password || undefined, private_key: privateKey || undefined, passphrase: passphrase || undefined,
    clear_password: clearPassword && !password,
  })

  const fail = (err: unknown) => {
    const e = err as ApiError
    setFields(e.fields || {})
    if (!e.fields || !Object.keys(e.fields).length) setError(e.message)
    if (e.fields && Object.keys(e.fields).some((k) => !['name', 'hostname', 'port', 'username', 'password', 'private_key', 'passphrase', 'protocol'].includes(k))) setAdvanced(true)
  }

  const save = async (e?: React.FormEvent | null, connectAfter = false) => {
    e?.preventDefault()
    if (saving) return
    if (f.protocol === 'web' && !parseWebAddress(webAddr)) {
      setFields({ hostname: 'Enter an address like https://192.168.1.1 or http://nas.local:5000' })
      return
    }
    // Pop-up blockers only allow a new tab during the click itself.
    const pending = connectAfter && f.protocol === 'web' ? openPendingWindow(f.name || 'Web connection') : null
    if (connectAfter && f.protocol === 'web' && !pending) return
    setSaving(true); setError(''); setFields({})
    try {
      const { connection: saved } = editing ? await api.updateConnection(connection!.id, payload()) : await api.createConnection(payload())
      await refreshConnections()
      void refreshStatuses()
      toast(editing ? 'Connection saved' : 'Connection created')
      onClose()
      if (connectAfter && pending) void openWebConnection(saved, pending)
      else if (connectAfter) openSession(saved)
    } catch (err) { try { pending?.win.close() } catch { /* gone */ } fail(err) } finally { setSaving(false) }
  }

  const runTest = async () => {
    setTesting(true); setTest(null); setError(''); setFields({})
    try { setTest(await api.testConnection(connection?.id || 0, payload())) } catch (err) { fail(err) } finally { setTesting(false) }
  }

  const ssh = f.protocol === 'ssh', rdp = f.protocol === 'rdp', vnc = f.protocol === 'vnc', web = f.protocol === 'web'
  const authMethod = opt('auth_method', 'password')
  const promptCreds = !!opt('prompt_credentials', false)
  const display = f.port >= 5900 && f.port <= 5999 ? f.port - 5900 : null

  return (
    <Modal open onClose={onClose} title={editing ? 'Edit connection' : 'New connection'} width="max-w-xl"
      description={editing ? `${connection!.protocol.toUpperCase()} · ${connection!.hostname}` : 'Add a computer you want to reach from your browser.'}
      footer={<>
        <Button onClick={runTest} loading={testing} className="mr-auto"><PlugZap className="h-4 w-4" />Test connection</Button>
        <Button onClick={onClose}>Cancel</Button>
        {editing
          ? <Button variant="primary" loading={saving} onClick={() => void save()}>Save changes</Button>
          : <>
              <Button loading={saving} onClick={() => void save()}>Create</Button>
              <Button variant="primary" loading={saving} onClick={() => void save(null, true)}>Create and connect</Button>
            </>}
      </>}>
      <form onSubmit={save} className="space-y-4">
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-4" role="radiogroup" aria-label="Protocol">
          {PROTOCOLS.map((p) => (
            <button type="button" key={p.value} role="radio" aria-checked={f.protocol === p.value} onClick={() => changeProtocol(p.value)}
              className={cx('flex items-center gap-2.5 rounded-xl border p-2.5 text-left transition-colors',
                f.protocol === p.value ? 'border-accent/60 bg-accent/[0.06] ring-1 ring-accent/30' : 'border-line hover:bg-raised')}>
              <ProtocolIcon protocol={p.value} />
              <div className="min-w-0"><div className="text-[13px] font-semibold">{p.title}</div><div className="truncate text-2xs text-muted">{p.sub}</div></div>
            </button>
          ))}
        </div>
        {error && <Alert>{error}</Alert>}

        <Field label="Name" error={fields.name}>
          <Input value={f.name} onChange={(e) => set('name', e.target.value)} placeholder={ssh ? 'Build server' : rdp ? 'Office PC' : web ? 'Router admin' : 'Lab workstation'} invalid={!!fields.name} maxLength={80} />
        </Field>
        {web && (<>
          <Field label="Web address" error={fields.hostname}
            hint="The address you would use on your local network, for example https://192.168.1.1 or https://192.168.1.20:8006. It opens in a new tab through RemoteDesk; you sign in on the device's own page.">
            <Input value={webAddr} onChange={(e) => { setWebAddr(e.target.value); setTest(null) }} placeholder="https://192.168.1.1"
              spellCheck={false} autoCapitalize="off" className="font-mono text-[13px]" invalid={!!fields.hostname} />
          </Field>
          <Switch checked={opt('ignore_cert', true)} onChange={(v) => setOpt('ignore_cert', v)} label="Accept self-signed certificates"
            description="Routers, NAS boxes and hypervisors usually use one. Turn off only if the device has a certificate from a trusted authority." />
        </>)}
        {!web && <div className="grid grid-cols-[1fr_110px] gap-3">
          <Field label={<span className="flex items-center justify-between">Hostname or IP address
              <button type="button" onClick={() => setScanOpen(true)} className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline"><Radar className="h-3.5 w-3.5" />Scan network</button>
            </span>} error={fields.hostname}>
            <Input value={f.hostname} onChange={(e) => set('hostname', e.target.value)} placeholder="192.168.1.20" invalid={!!fields.hostname} spellCheck={false} autoCapitalize="off" className="font-mono text-[13px]" />
          </Field>
          <Field label="Port" error={fields.port} hint={vnc && display !== null ? `Display :${display}` : undefined}>
            <Input type="number" min={1} max={65535} value={f.port || ''} onChange={(e) => set('port', Number(e.target.value))} invalid={!!fields.port} className="font-mono text-[13px]" />
          </Field>
        </div>}

        {ssh && (
          <Field label="Authentication">
            <Segmented value={authMethod} onChange={(v) => setOpt('auth_method', v)} options={[
              { value: 'password', label: 'Password' }, { value: 'key', label: 'Private key' }, { value: 'prompt', label: 'Ask every time' }]} />
          </Field>
        )}
        {(rdp || vnc) && (
          <Switch checked={promptCreds} onChange={(v) => setOpt('prompt_credentials', v)} label="Ask for credentials every time" description="Nothing is stored; you enter them when connecting." />
        )}

        {!web && <div className={cx('grid gap-3', (!vnc && !(ssh && authMethod !== 'password') && !promptCreds) ? 'sm:grid-cols-2' : '')}>
          {(!vnc || !promptCreds) && (
            <Field label={vnc ? 'Username (only if your VNC server requires one)' : 'Username'} error={fields.username}>
              <Input value={f.username} onChange={(e) => set('username', e.target.value)} autoComplete="off" spellCheck={false} autoCapitalize="off" invalid={!!fields.username} />
            </Field>
          )}
          {((ssh && authMethod === 'password') || ((rdp || vnc) && !promptCreds)) && (
            <Field label={vnc ? 'VNC password' : 'Password'} error={fields.password}
              hint={editing && connection!.has_password && !password
                ? <span>A password is stored. Leave blank to keep it{' '}
                    <button type="button" className="text-accent hover:underline" onClick={() => setClearPassword((v) => !v)}>{clearPassword ? '(will be removed - undo)' : 'or remove it'}</button>.</span>
                : ssh ? 'Leave blank to be asked when connecting.' : undefined}>
              <Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" placeholder={editing && connection!.has_password ? '••••••••' : ''} invalid={!!fields.password} />
            </Field>
          )}
        </div>}

        {ssh && authMethod === 'key' && (<>
          <Field label="Private key" error={fields.private_key}
            hint={editing && connection!.has_private_key && !privateKey ? 'A key is stored. Paste a new one to replace it.' : 'OpenSSH or PEM format. Stored encrypted; it is never shown again.'}>
            <Textarea rows={4} value={privateKey} onChange={(e) => setPrivateKey(e.target.value)} spellCheck={false} invalid={!!fields.private_key}
              placeholder={'-----BEGIN OPENSSH PRIVATE KEY-----'} className="font-mono text-xs" />
          </Field>
          <Field label="Key passphrase (if the key is encrypted)" error={fields.passphrase}>
            <Input type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} autoComplete="new-password" invalid={!!fields.passphrase} />
          </Field>
        </>)}
        {rdp && !promptCreds && (
          <Field label="Domain (optional)"><Input value={opt('domain', '')} onChange={(e) => setOpt('domain', e.target.value)} placeholder="CORP" autoComplete="off" /></Field>
        )}

        <div className="flex items-center justify-between">
          <button type="button" onClick={() => setAdvanced((v) => !v)} className="flex items-center gap-1 text-[13px] font-medium text-muted hover:text-fg">
            <ChevronRight className={cx('h-4 w-4 transition-transform', advanced && 'rotate-90')} /> More options
          </button>
          <button type="button" onClick={() => set('is_favorite', !f.is_favorite)} aria-pressed={f.is_favorite}
            className={cx('flex items-center gap-1.5 rounded-md px-2 py-1 text-[13px] font-medium transition-colors', f.is_favorite ? 'text-warn' : 'text-muted hover:text-fg')}>
            <Star className={cx('h-4 w-4', f.is_favorite && 'fill-current')} /> Favorite
          </button>
        </div>

        {advanced && (
          <div className="space-y-4 rounded-xl border border-line bg-raised/40 p-4 animate-fade-in">
            <Field label="Description" error={fields.description}>
              <Input value={f.description} onChange={(e) => set('description', e.target.value)} maxLength={500} placeholder="Optional note" />
            </Field>
            {ssh && (
              <div className="grid grid-cols-2 gap-3">
                <Field label="Font size"><Input type="number" min={9} max={28} value={opt('font_size', 14)} onChange={(e) => setOpt('font_size', Number(e.target.value))} /></Field>
                <Field label="Scrollback lines"><Input type="number" min={100} max={100000} step={500} value={opt('scrollback', 5000)} onChange={(e) => setOpt('scrollback', Number(e.target.value))} /></Field>
              </div>
            )}
            {rdp && (<>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Security mode">
                  <Select value={opt('security', 'any')} onChange={(e) => setOpt('security', e.target.value)}>
                    <option value="any">Automatic</option><option value="nla">NLA (Network Level Authentication)</option>
                    <option value="tls">TLS</option><option value="rdp">Standard RDP encryption</option>
                  </Select>
                </Field>
                <Field label="Performance">
                  <Select value={opt('performance', 'balanced')} onChange={(e) => setF((p) => ({ ...p, options: { ...p.options, performance: e.target.value, ...PERF[e.target.value] } }))}>
                    <option value="fast">Fastest</option><option value="balanced">Balanced</option><option value="best">Best appearance</option>
                  </Select>
                </Field>
                <Field label="Resolution">
                  <Select value={opt('width') ? `${opt('width')}x${opt('height')}` : 'auto'} onChange={(e) => {
                    const [w, h] = e.target.value === 'auto' ? [0, 0] : e.target.value.split('x').map(Number)
                    setF((p) => ({ ...p, options: { ...p.options, width: w, height: h } }))
                  }}>
                    <option value="auto">Match browser window</option>
                    {['1280x720', '1366x768', '1600x900', '1920x1080', '2560x1440'].map((r) => <option key={r} value={r}>{r.replace('x', ' × ')}</option>)}
                  </Select>
                </Field>
                <Field label="Color depth">
                  <Select value={opt('color_depth', 0)} onChange={(e) => setOpt('color_depth', Number(e.target.value))}>
                    <option value={0}>Automatic</option><option value={16}>16-bit (faster)</option><option value={24}>24-bit</option><option value={32}>32-bit</option>
                  </Select>
                </Field>
              </div>
              <Switch checked={opt('ignore_cert', true)} onChange={(v) => setOpt('ignore_cert', v)} label="Accept self-signed certificates"
                description="Most Windows PCs use a self-signed certificate. Turn off only if the PC has a certificate issued by a trusted authority." />
              <Switch checked={!opt('disable_audio', false)} onChange={(v) => setOpt('disable_audio', !v)} label="Play remote audio" />
              <Switch checked={opt('console', false)} onChange={(v) => setOpt('console', v)} label="Connect to the console session" description="Windows Server administrative session." />
            </>)}
            {vnc && (<>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Color depth">
                  <Select value={opt('color_depth', 0)} onChange={(e) => setOpt('color_depth', Number(e.target.value))}>
                    <option value={0}>Automatic</option><option value={8}>8-bit (fastest)</option><option value={16}>16-bit</option><option value={24}>24-bit</option>
                  </Select>
                </Field>
                <Field label="Mouse pointer">
                  <Select value={opt('cursor', '')} onChange={(e) => setOpt('cursor', e.target.value)}>
                    <option value="">Local (responsive)</option><option value="remote">Remote (drawn by server)</option>
                  </Select>
                </Field>
              </div>
              <Switch checked={opt('read_only', false)} onChange={(v) => setOpt('read_only', v)} label="View only" description="Watch the screen without sending input." />
              <Switch checked={opt('swap_red_blue', false)} onChange={(v) => setOpt('swap_red_blue', v)} label="Swap red and blue" description="Fixes wrong colours with some VNC servers." />
            </>)}
            {(rdp || vnc) && (
              <Field label="Clipboard">
                <Select value={opt('clipboard', 'both')} onChange={(e) => setOpt('clipboard', e.target.value)}>
                  <option value="both">Copy and paste in both directions</option><option value="copy">Remote to local only</option>
                  <option value="paste">Local to remote only</option><option value="none">Disabled</option>
                </Select>
              </Field>
            )}
          </div>
        )}

        {test && (
          <div className="rounded-xl border border-line p-3.5 animate-fade-in">
            <div className={cx('mb-2 text-[13px] font-semibold', test.ok ? 'text-ok' : 'text-danger')}>
              {test.ok ? 'The computer is reachable' : explain(test.failure?.category || '').title}
            </div>
            <ul className="space-y-1.5">
              {test.steps.map((s) => (
                <li key={s.label} className="flex items-start gap-2 text-xs">
                  {s.status === 'ok' ? <CheckCircle2 className="mt-px h-3.5 w-3.5 shrink-0 text-ok" /> : s.status === 'fail' ? <XCircle className="mt-px h-3.5 w-3.5 shrink-0 text-danger" /> : <MinusCircle className="mt-px h-3.5 w-3.5 shrink-0 text-faint" />}
                  <span className="min-w-0"><span className="font-medium">{s.label}</span> <span className="break-words text-muted">· {s.detail}</span></span>
                </li>
              ))}
            </ul>
            {!test.ok && test.failure && <p className="mt-2.5 text-xs">{explain(test.failure.category).action}</p>}
          </div>
        )}
        <button type="submit" className="hidden" />
      </form>
      {scanOpen && (
        <NetworkScan onClose={() => setScanOpen(false)} onPick={(d) => {
          const v = discoveredToInput(d)
          setF((p) => ({ ...p, ...v, name: p.name || v.name!, options: p.protocol === d.protocol ? p.options : defaultOptions(d.protocol) }))
          setTest(null); setFields({}); setScanOpen(false)
        }} />
      )}
    </Modal>
  )
}
