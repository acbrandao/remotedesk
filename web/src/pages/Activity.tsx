import { useEffect, useState } from 'react'
import { Activity, KeyRound, LogIn, LogOut, MonitorPlay, Pencil, Plus, ShieldAlert, ShieldCheck, Trash2, UserCog, AlertTriangle, PlugZap, Radar } from 'lucide-react'
import type { AuditEvent } from '../lib/api'
import { dateTime, timeAgo } from '../lib/format'
import { Button, Card, EmptyState, Spinner, toast, cx } from '../components/ui'

const labels: Record<string, [string, typeof Activity, string?]> = {
  'auth.login': ['Signed in', LogIn], 'auth.logout': ['Signed out', LogOut], 'auth.login_failed': ['Failed sign-in', AlertTriangle, 'text-danger'],
  'auth.register': ['Account created', Plus], 'auth.password_reset': ['Password reset', KeyRound], 'auth.reset_requested': ['Password reset requested', KeyRound],
  'account.password_changed': ['Password changed', KeyRound], 'account.profile_updated': ['Profile updated', UserCog],
  'account.previews_enabled': ['Screen previews turned on', UserCog], 'account.previews_disabled': ['Screen previews turned off', UserCog],
  'account.mfa_enabled': ['Two-factor enabled', ShieldCheck], 'account.mfa_disabled': ['Two-factor disabled', ShieldAlert, 'text-warn'],
  'connection.created': ['Connection created', Plus], 'connection.updated': ['Connection updated', Pencil], 'connection.deleted': ['Connection deleted', Trash2],
  'connection.test': ['Connection tested', PlugZap],
  'network.scan': ['Network scan started', Radar], 'network.scan_done': ['Network scan finished', Radar],
  'session.start': ['Session started', MonitorPlay], 'session.ended': ['Session ended', MonitorPlay], 'session.failed': ['Session failed', AlertTriangle, 'text-danger'],
  'session.resume': ['Session re-attached', MonitorPlay],
  'hostkey.trust': ['Host key trusted', ShieldCheck], 'hostkey.mismatch': ['Host key mismatch', ShieldAlert, 'text-danger'], 'hostkey.removed': ['Trusted host key removed', Trash2],
}

export function describeEvent(type: string) {
  if (labels[type]) return labels[type]
  if (type.startsWith('admin.')) return [type.slice(6).replace(/_/g, ' ').replace(/^\w/, (c) => c.toUpperCase()), UserCog] as [string, typeof Activity]
  return [type, Activity] as [string, typeof Activity]
}

export function EventList({ load, showUser }: { load: (before: number) => Promise<{ events: AuditEvent[] }>; showUser?: boolean }) {
  const [events, setEvents] = useState<AuditEvent[] | null>(null)
  const [more, setMore] = useState(true)
  const [busy, setBusy] = useState(false)
  useEffect(() => { load(0).then((r) => { setEvents(r.events); setMore(r.events.length >= 50) }).catch((e) => toast(e.message, 'danger')) }, [load])
  if (events === null) return <div className="flex justify-center py-16"><Spinner className="h-5 w-5" /></div>
  if (!events.length) return <EmptyState icon={<Activity className="h-5 w-5" />} title="No activity yet" />
  return (<>
    <Card className="divide-y divide-line">
      {events.map((e) => {
        const [label, Icon, tone] = describeEvent(e.event_type)
        return (
          <div key={e.id} className="flex items-start gap-3 px-4 py-3">
            <div className={cx('mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-raised', tone || 'text-muted')}><Icon className="h-3.5 w-3.5" /></div>
            <div className="min-w-0 flex-1">
              <div className="text-[13px]"><span className="font-medium">{label}</span>{showUser && e.username && <span className="text-muted"> · {e.username}</span>}</div>
              {e.details && <div className="mt-0.5 break-words text-xs text-muted">{e.details}</div>}
            </div>
            <div className="shrink-0 text-right text-xs text-faint" title={dateTime(e.timestamp)}>
              <div>{timeAgo(e.timestamp)}</div>{e.source_ip && <div className="font-mono text-2xs">{e.source_ip}</div>}
            </div>
          </div>
        )
      })}
    </Card>
    {more && (
      <div className="mt-4 flex justify-center">
        <Button loading={busy} onClick={async () => {
          setBusy(true)
          try { const r = await load(events[events.length - 1].id); setEvents([...events, ...r.events]); setMore(r.events.length >= 50) } finally { setBusy(false) }
        }}>Load older</Button>
      </div>
    )}
  </>)
}

import { api } from '../lib/api'
import { PageHeader } from '../components/ui'
const loadOwn = (before: number) => api.activity(before)

export function ActivityPage() {
  return (<>
    <PageHeader title="Activity Log" description="Sign-ins, connection changes and sessions on your account." />
    <EventList load={loadOwn} />
  </>)
}
