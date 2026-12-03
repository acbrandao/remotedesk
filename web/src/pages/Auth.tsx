import { useEffect, useState } from 'react'
import { api, ApiError } from '../lib/api'
import { navigate } from '../lib/router'
import { signedIn } from '../App'
import { Alert, Button, Field, Input } from '../components/ui'
import { Logo } from '../components/Shell'

function Link({ to, children }: { to: string; children: React.ReactNode }) {
  return <a href={to} onClick={(e) => { e.preventDefault(); navigate(to) }} className="font-medium text-accent hover:underline">{children}</a>
}

export function AuthPage({ path }: { path: string }) {
  const [boot, setBoot] = useState<{ registration_enabled: boolean; email_reset_enabled: boolean } | null>(null)
  useEffect(() => { api.bootstrap().then(setBoot).catch(() => setBoot({ registration_enabled: false, email_reset_enabled: false })) }, [])
  return (
    <div className="flex min-h-full items-center justify-center px-4 py-10">
      <div className="w-full max-w-[380px]">
        <Logo className="mb-7 justify-center" />
        <div className="rounded-2xl border border-line bg-surface p-6 shadow-card sm:p-7">
          {path === '/register' ? <Register enabled={!!boot?.registration_enabled} />
            : path === '/forgot' ? <Forgot emailEnabled={!!boot?.email_reset_enabled} />
            : path === '/reset' ? <Reset />
            : <Login />}
        </div>
        <p className="mt-5 text-center text-[13px] text-muted">
          {path === '/login' ? (boot?.registration_enabled ? <>New here? <Link to="/register">Create an account</Link></> : 'Accounts are created by your administrator.')
            : <Link to="/login">Back to sign in</Link>}
        </p>
      </div>
    </div>
  )
}

function Login() {
  const [login, setLogin] = useState('')
  const [password, setPassword] = useState('')
  const [totp, setTotp] = useState('')
  const [needMfa, setNeedMfa] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (busy) return
    setBusy(true); setError('')
    try {
      const r = await api.login(login, password, needMfa ? totp : undefined)
      signedIn(r.user, r.csrf)
      navigate('/', true)
    } catch (err) {
      const e2 = err as ApiError
      if (e2.code === 'mfa_required') { setNeedMfa(true) } else { setError(e2.message); if (e2.code === 'mfa_invalid') setTotp('') }
    } finally { setBusy(false) }
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <div>
        <h1 className="text-lg font-semibold tracking-tight">{needMfa ? 'Two-factor verification' : 'Sign in'}</h1>
        <p className="mt-1 text-[13px] text-muted">{needMfa ? 'Enter the 6-digit code from your authenticator app.' : 'Access your remote computers.'}</p>
      </div>
      {error && <Alert>{error}</Alert>}
      {!needMfa ? (<>
        <Field label="Username or email" htmlFor="login"><Input id="login" autoFocus autoComplete="username" value={login} onChange={(e) => setLogin(e.target.value)} required /></Field>
        <Field label={<span className="flex justify-between">Password <Link to="/forgot">Forgot?</Link></span>} htmlFor="password">
          <Input id="password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </Field>
      </>) : (
        <Field label="Verification code" htmlFor="totp">
          <Input id="totp" autoFocus inputMode="numeric" autoComplete="one-time-code" maxLength={7} className="text-center font-mono text-lg tracking-[0.4em]"
            value={totp} onChange={(e) => setTotp(e.target.value.replace(/[^0-9]/g, ''))} required />
        </Field>
      )}
      <Button variant="primary" type="submit" loading={busy} className="w-full justify-center">{needMfa ? 'Verify' : 'Sign in'}</Button>
      {needMfa && <button type="button" className="w-full text-center text-[13px] text-muted hover:text-fg" onClick={() => { setNeedMfa(false); setTotp(''); setError('') }}>Use a different account</button>}
    </form>
  )
}

function Register({ enabled }: { enabled: boolean }) {
  const [f, setF] = useState({ email: '', username: '', password: '' })
  const [error, setError] = useState('')
  const [fields, setFields] = useState<Record<string, string>>({})
  const [busy, setBusy] = useState(false)
  if (!enabled) return <Alert tone="info" title="Registration is closed">Ask your administrator to create an account for you.</Alert>
  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setBusy(true); setError(''); setFields({})
    try {
      const r = await api.register(f.email, f.username, f.password)
      signedIn(r.user, r.csrf)
      navigate('/', true)
    } catch (err) { const e2 = err as ApiError; setFields(e2.fields); if (!Object.keys(e2.fields).length) setError(e2.message) } finally { setBusy(false) }
  }
  return (
    <form onSubmit={submit} className="space-y-4">
      <div><h1 className="text-lg font-semibold tracking-tight">Create your account</h1><p className="mt-1 text-[13px] text-muted">Your connections are private to you.</p></div>
      {error && <Alert>{error}</Alert>}
      <Field label="Email" error={fields.email}><Input type="email" autoFocus autoComplete="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} invalid={!!fields.email} required /></Field>
      <Field label="Username" error={fields.username}><Input autoComplete="username" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} invalid={!!fields.username} required /></Field>
      <Field label="Password" error={fields.password} hint="At least 10 characters."><Input type="password" autoComplete="new-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} invalid={!!fields.password} required /></Field>
      <Button variant="primary" type="submit" loading={busy} className="w-full justify-center">Create account</Button>
    </form>
  )
}

function Forgot({ emailEnabled }: { emailEnabled: boolean }) {
  const [email, setEmail] = useState('')
  const [sent, setSent] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  if (!emailEnabled) {
    return (<div className="space-y-3">
      <h1 className="text-lg font-semibold tracking-tight">Reset your password</h1>
      <Alert tone="info" title="Ask your administrator">Email resets are not configured on this server. An administrator can issue you a one-time reset link from Administration → Users.</Alert>
    </div>)
  }
  if (sent) return <Alert tone="ok" title="Check your inbox">If an account exists for that address, a reset link is on its way. It expires in one hour.</Alert>
  return (
    <form className="space-y-4" onSubmit={async (e) => { e.preventDefault(); setBusy(true); setError(''); try { await api.forgot(email); setSent(true) } catch (err) { setError((err as Error).message) } finally { setBusy(false) } }}>
      <div><h1 className="text-lg font-semibold tracking-tight">Reset your password</h1><p className="mt-1 text-[13px] text-muted">We will email you a single-use link.</p></div>
      {error && <Alert>{error}</Alert>}
      <Field label="Email"><Input type="email" autoFocus value={email} onChange={(e) => setEmail(e.target.value)} required /></Field>
      <Button variant="primary" type="submit" loading={busy} className="w-full justify-center">Send reset link</Button>
    </form>
  )
}

function Reset() {
  // The token arrives in the URL fragment, which is never sent to the
  // server; it is read once and then removed from the address bar.
  const [token] = useState(() => new URLSearchParams(window.location.hash.slice(1)).get('token') || '')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [done, setDone] = useState(false)
  const [busy, setBusy] = useState(false)
  useEffect(() => { if (token) history.replaceState(null, '', '/reset') }, [token])
  if (!token) return <Alert title="Reset link incomplete">Open the full link you were given, or request a new one.</Alert>
  if (done) return (<div className="space-y-4"><Alert tone="ok" title="Password updated">You can now sign in with your new password.</Alert><Button variant="primary" className="w-full justify-center" onClick={() => navigate('/login')}>Sign in</Button></div>)
  return (
    <form className="space-y-4" onSubmit={async (e) => { e.preventDefault(); setBusy(true); setError(''); try { await api.reset(token, password); setDone(true) } catch (err) { const e2 = err as ApiError; setError(e2.fields.password || e2.message) } finally { setBusy(false) } }}>
      <div><h1 className="text-lg font-semibold tracking-tight">Choose a new password</h1><p className="mt-1 text-[13px] text-muted">You will be signed out everywhere else.</p></div>
      {error && <Alert>{error}</Alert>}
      <Field label="New password" hint="At least 10 characters."><Input type="password" autoFocus autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} required /></Field>
      <Button variant="primary" type="submit" loading={busy} className="w-full justify-center">Update password</Button>
    </form>
  )
}
