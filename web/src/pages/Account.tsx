import { useEffect, useState } from 'react'
import qrcode from 'qrcode-generator'
import { Monitor, Moon, ShieldCheck, Sun, Trash2 } from 'lucide-react'
import { Switch } from '../components/ui'
import { api, ApiError, type KnownHost } from '../lib/api'
import { appStore, useApp } from '../App'
import { timeAgo } from '../lib/format'
import { setTheme, useTheme } from '../lib/theme'
import { Alert, Badge, Button, Card, confirmDialog, Field, Input, PageHeader, Segmented, toast } from '../components/ui'

function Section({ title, description, children }: { title: string; description?: string; children: React.ReactNode }) {
  return (
    <Card className="grid gap-6 p-5 md:grid-cols-[220px_1fr] md:p-6">
      <div><h2 className="text-sm font-semibold">{title}</h2>{description && <p className="mt-1 text-xs text-muted">{description}</p>}</div>
      <div className="min-w-0">{children}</div>
    </Card>
  )
}

function Profile() {
  const { user } = useApp()
  const [email, setEmail] = useState(user!.email)
  const [username, setUsername] = useState(user!.username)
  const [fields, setFields] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState(false)
  const save = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setFields({})
    try { const r = await api.updateMe(email, username); appStore.set((s) => ({ ...s, user: r.user })); toast('Profile updated') }
    catch (err) { const e2 = err as ApiError; setFields(e2.fields); if (!Object.keys(e2.fields).length) toast(e2.message, 'danger') } finally { setBusy(false) }
  }
  return (
    <form onSubmit={save} className="max-w-md space-y-4">
      <Field label="Username" error={fields.username}><Input value={username} onChange={(e) => setUsername(e.target.value)} invalid={!!fields.username} /></Field>
      <Field label="Email" error={fields.email}><Input type="email" value={email} onChange={(e) => setEmail(e.target.value)} invalid={!!fields.email} /></Field>
      <Button variant="primary" type="submit" loading={busy} disabled={email === user!.email && username === user!.username}>Save profile</Button>
    </form>
  )
}

function Password() {
  const [cur, setCur] = useState(''); const [next, setNext] = useState('')
  const [fields, setFields] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState(false)
  return (
    <form className="max-w-md space-y-4" onSubmit={async (e) => {
      e.preventDefault(); setBusy(true); setFields({})
      try { await api.changePassword(cur, next); setCur(''); setNext(''); toast('Password changed. Other devices were signed out.') }
      catch (err) { const e2 = err as ApiError; setFields(e2.fields); if (!Object.keys(e2.fields).length) toast(e2.message, 'danger') } finally { setBusy(false) }
    }}>
      <Field label="Current password" error={fields.current}><Input type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} invalid={!!fields.current} /></Field>
      <Field label="New password" error={fields.new} hint="At least 10 characters."><Input type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} invalid={!!fields.new} /></Field>
      <Button variant="primary" type="submit" loading={busy} disabled={!cur || !next}>Change password</Button>
    </form>
  )
}

function MFA() {
  const { user } = useApp()
  const [setup, setSetup] = useState<{ secret: string; otpauth_url: string } | null>(null)
  const [code, setCode] = useState(''); const [pw, setPw] = useState('')
  const [err, setErr] = useState(''); const [busy, setBusy] = useState(false)
  const refresh = async () => { const me = await api.me(); appStore.set((s) => ({ ...s, user: me.user })) }
  const qr = setup ? (() => { const q = qrcode(0, 'M'); q.addData(setup.otpauth_url); q.make(); return q.createDataURL(4, 2) })() : ''

  if (user!.mfa_enabled) {
    return (
      <form className="max-w-md space-y-4" onSubmit={async (e) => {
        e.preventDefault(); setBusy(true); setErr('')
        try { await api.mfaDisable(pw); setPw(''); await refresh(); toast('Two-factor authentication disabled', 'info') }
        catch (e2) { const a = e2 as ApiError; setErr(a.fields.password || a.message) } finally { setBusy(false) }
      }}>
        <div className="flex items-center gap-2 text-[13px]"><ShieldCheck className="h-4 w-4 text-ok" /><span className="font-medium">Enabled.</span><span className="text-muted">A code is required at every sign-in.</span></div>
        <Field label="Confirm with your password to disable" error={err}><Input type="password" value={pw} onChange={(e) => setPw(e.target.value)} invalid={!!err} /></Field>
        <Button variant="danger" type="submit" loading={busy} disabled={!pw}>Disable two-factor</Button>
      </form>
    )
  }
  if (!setup) return (
    <div className="max-w-md space-y-3">
      <p className="text-[13px] text-muted">Protect your account with a time-based code from an authenticator app (1Password, Google Authenticator, Authy and others).</p>
      <Button variant="primary" loading={busy} onClick={async () => { setBusy(true); try { setSetup(await api.mfaSetup()) } catch (e) { toast((e as Error).message, 'danger') } finally { setBusy(false) } }}>Set up two-factor</Button>
    </div>
  )
  return (
    <form className="max-w-md space-y-4" onSubmit={async (e) => {
      e.preventDefault(); setBusy(true); setErr('')
      try { await api.mfaEnable(code); setSetup(null); setCode(''); await refresh(); toast('Two-factor authentication enabled') }
      catch (e2) { const a = e2 as ApiError; setErr(a.fields.code || a.message) } finally { setBusy(false) }
    }}>
      <div className="flex gap-4">
        <img src={qr} alt="QR code for your authenticator app" className="h-36 w-36 shrink-0 rounded-lg border border-line bg-white p-1" />
        <div className="min-w-0 text-[13px] text-muted">Scan the code with your authenticator app, or enter this key manually:
          <div className="mt-2 break-all rounded-md bg-raised px-2 py-1.5 font-mono text-xs text-fg">{setup.secret.match(/.{1,4}/g)?.join(' ')}</div>
        </div>
      </div>
      <Field label="Enter the 6-digit code to confirm" error={err}>
        <Input inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))} className="max-w-[160px] font-mono tracking-widest" invalid={!!err} />
      </Field>
      <div className="flex gap-2"><Button variant="primary" type="submit" loading={busy} disabled={code.length !== 6}>Enable</Button><Button type="button" onClick={() => setSetup(null)}>Cancel</Button></div>
    </form>
  )
}

function Previews() {
  const { user } = useApp()
  const [busy, setBusy] = useState(false)
  const set = async (on: boolean) => {
    if (!on && !(await confirmDialog({ title: 'Turn off screen previews?', message: 'Existing previews are deleted from the server and no new ones are captured.', confirm: 'Turn off', danger: true }))) return
    setBusy(true)
    try {
      const r = await api.setPreviews(on)
      appStore.set((s) => ({ ...s, user: r.user, connections: on ? s.connections : s.connections.map((c) => ({ ...c, preview_at: 0 })) }))
      toast(on ? 'Screen previews turned on' : 'Screen previews turned off and deleted')
    } catch (e) { toast((e as Error).message, 'danger') } finally { setBusy(false) }
  }
  return (
    <div className="max-w-md">
      <Switch checked={user!.previews_enabled} disabled={busy} onChange={(v) => void set(v)} label="Show screen previews on connection cards"
        description="After you connect, a small picture of the remote screen (or terminal) is saved for that connection's card. Previews are encrypted on the server and only you can see them; you can remove one from a card's menu." />
    </div>
  )
}

function KnownHosts() {
  const [list, setList] = useState<KnownHost[] | null>(null)
  const load = () => api.knownHosts().then((r) => setList(r.known_hosts)).catch(() => setList([]))
  useEffect(() => { void load() }, [])
  if (!list) return null
  if (!list.length) return <p className="text-[13px] text-muted">No SSH host keys trusted yet. You will be asked to verify each host on its first connection.</p>
  return (
    <div className="divide-y divide-line rounded-lg border border-line">
      {list.map((k) => (
        <div key={k.id} className="flex items-center gap-3 px-3 py-2.5">
          <div className="min-w-0 flex-1">
            <div className="font-mono text-[13px]">{k.host}:{k.port} <Badge className="ml-1">{k.key_type}</Badge></div>
            <div className="truncate font-mono text-2xs text-muted" title={k.fingerprint}>{k.fingerprint} · trusted {timeAgo(k.created_at).toLowerCase()}</div>
          </div>
          <Button variant="ghost" size="icon-sm" title="Remove" className="hover:text-danger" onClick={async () => {
            if (!(await confirmDialog({ title: 'Remove trusted key?', message: `You will be asked to verify ${k.host} again on the next connection.`, confirm: 'Remove', danger: true }))) return
            await api.deleteKnownHost(k.id); void load()
          }}><Trash2 className="h-3.5 w-3.5" /></Button>
        </div>
      ))}
    </div>
  )
}

export function AccountPage() {
  const theme = useTheme()
  return (<>
    <PageHeader title="Account Settings" />
    <div className="space-y-4">
      <Section title="Profile" description="How you sign in and how others see you."><Profile /></Section>
      <Section title="Appearance">
        <Segmented value={theme} onChange={setTheme} options={[
          { value: 'light', label: <><Sun className="h-3.5 w-3.5" />Light</> }, { value: 'dark', label: <><Moon className="h-3.5 w-3.5" />Dark</> },
          { value: 'system', label: <><Monitor className="h-3.5 w-3.5" />System</> }]} />
      </Section>
      <Section title="Screen previews" description="Pictures of your computers on their cards."><Previews /></Section>
      <Section title="Password" description="Changing it signs you out on other devices."><Password /></Section>
      <Section title="Two-factor authentication" description="A second step at sign-in."><MFA /></Section>
      <Section title="Trusted SSH hosts" description="Host keys you have verified."><KnownHosts /></Section>
      <Alert tone="info" title="Your credentials are private">Stored passwords and keys are encrypted with AES-256-GCM and are never shown again, not even to administrators.</Alert>
    </div>
  </>)
}
