// Design-system primitives. Deliberately small: a handful of well-made
// components used consistently everywhere.
import React, { forwardRef, useEffect, useId, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { AlertTriangle, CheckCircle2, Globe, Info, Loader2, Monitor, MonitorSmartphone, Terminal, X, XCircle } from 'lucide-react'
import { createStore, useStore } from '../lib/store'
import type { Protocol } from '../lib/api'

export const cx = (...c: (string | false | null | undefined)[]) => c.filter(Boolean).join(' ')

// ---------- Button ----------
type Variant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'subtle'
type Size = 'sm' | 'md' | 'icon' | 'icon-sm'
const variants: Record<Variant, string> = {
  primary: 'bg-accent text-accent-fg hover:bg-accent/90 shadow-sm',
  secondary: 'bg-surface text-fg border border-line hover:bg-raised shadow-card',
  ghost: 'text-muted hover:text-fg hover:bg-raised',
  subtle: 'bg-raised text-fg hover:bg-line/70',
  danger: 'bg-danger text-white hover:bg-danger/90 shadow-sm',
}
const sizes: Record<Size, string> = {
  sm: 'h-8 px-3 text-[13px] gap-1.5 rounded-md',
  md: 'h-9 px-3.5 text-sm gap-2 rounded-lg',
  icon: 'h-9 w-9 rounded-lg justify-center',
  'icon-sm': 'h-7 w-7 rounded-md justify-center',
}

export const Button = forwardRef<HTMLButtonElement, React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: Variant; size?: Size; loading?: boolean
}>(function Button({ variant = 'secondary', size = 'md', loading, className, children, disabled, ...rest }, ref) {
  return (
    <button ref={ref} disabled={disabled || loading}
      className={cx('inline-flex shrink-0 items-center font-medium transition-colors duration-100 disabled:pointer-events-none disabled:opacity-50 select-none',
        variants[variant], sizes[size], className)} {...rest}>
      {loading && <Loader2 className="h-4 w-4 animate-spin" />}
      {children}
    </button>
  )
})

// ---------- Form controls ----------
const inputBase = 'w-full rounded-lg border bg-surface px-3 text-sm text-fg placeholder:text-faint transition-colors focus:outline-none focus:ring-2 focus:ring-accent/25 focus:border-accent/60 disabled:opacity-60'

export const Input = forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement> & { invalid?: boolean }>(
  function Input({ className, invalid, ...rest }, ref) {
    return <input ref={ref} className={cx(inputBase, 'h-9', invalid ? 'border-danger/70' : 'border-line', className)} {...rest} />
  })

export const Textarea = forwardRef<HTMLTextAreaElement, React.TextareaHTMLAttributes<HTMLTextAreaElement> & { invalid?: boolean }>(
  function Textarea({ className, invalid, ...rest }, ref) {
    return <textarea ref={ref} className={cx(inputBase, 'py-2 scroll-thin', invalid ? 'border-danger/70' : 'border-line', className)} {...rest} />
  })

export function Select({ className, children, ...rest }: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select className={cx(inputBase, 'h-9 border-line pr-8 appearance-none bg-no-repeat bg-[right_0.6rem_center] bg-[length:14px]', className)}
      style={{ backgroundImage: "url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23888' stroke-width='2'%3E%3Cpath d='m6 9 6 6 6-6'/%3E%3C/svg%3E\")" }}
      {...rest}>{children}</select>
  )
}

export function Field({ label, hint, error, children, className, htmlFor }: {
  label?: React.ReactNode; hint?: React.ReactNode; error?: string; children: React.ReactNode; className?: string; htmlFor?: string
}) {
  return (
    <div className={cx('space-y-1.5', className)}>
      {label && <label htmlFor={htmlFor} className="block text-[13px] font-medium text-fg">{label}</label>}
      {children}
      {error ? <p className="text-xs text-danger">{error}</p> : hint ? <p className="text-xs text-muted">{hint}</p> : null}
    </div>
  )
}

export function Switch({ checked, onChange, label, description, disabled }: {
  checked: boolean; onChange: (v: boolean) => void; label?: React.ReactNode; description?: React.ReactNode; disabled?: boolean
}) {
  const id = useId()
  return (
    <div className="flex items-start justify-between gap-4">
      {label && (
        <label htmlFor={id} className="min-w-0 cursor-pointer">
          <div className="text-[13px] font-medium">{label}</div>
          {description && <div className="text-xs text-muted mt-0.5">{description}</div>}
        </label>
      )}
      <button id={id} type="button" role="switch" aria-checked={checked} disabled={disabled} onClick={() => onChange(!checked)}
        className={cx('relative mt-0.5 inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors disabled:opacity-50',
          checked ? 'bg-accent' : 'bg-line')}>
        <span className={cx('inline-block h-4 w-4 rounded-full bg-white shadow transition-transform', checked ? 'translate-x-[18px]' : 'translate-x-0.5')} />
      </button>
    </div>
  )
}

export function Segmented<T extends string>({ value, onChange, options, className }: {
  value: T; onChange: (v: T) => void; options: { value: T; label: React.ReactNode; title?: string }[]; className?: string
}) {
  return (
    <div className={cx('inline-flex rounded-lg bg-raised p-0.5', className)} role="radiogroup">
      {options.map((o) => (
        <button key={o.value} type="button" role="radio" aria-checked={value === o.value} title={o.title} onClick={() => onChange(o.value)}
          className={cx('inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-[13px] font-medium transition-colors',
            value === o.value ? 'bg-surface text-fg shadow-card' : 'text-muted hover:text-fg')}>
          {o.label}
        </button>
      ))}
    </div>
  )
}

// ---------- Surfaces ----------
export function Card({ className, children, ...rest }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cx('rounded-xl border border-line bg-surface shadow-card', className)} {...rest}>{children}</div>
}

export function Badge({ tone = 'neutral', children, className }: { tone?: 'neutral' | 'ok' | 'warn' | 'danger' | 'accent'; children: React.ReactNode; className?: string }) {
  const tones = {
    neutral: 'bg-raised text-muted', ok: 'bg-ok/10 text-ok', warn: 'bg-warn/10 text-warn', danger: 'bg-danger/10 text-danger', accent: 'bg-accent/10 text-accent',
  }
  return <span className={cx('inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-2xs font-medium', tones[tone], className)}>{children}</span>
}

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cx('h-4 w-4 animate-spin text-muted', className)} />
}

export function EmptyState({ icon, title, children, action }: { icon: React.ReactNode; title: string; children?: React.ReactNode; action?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-line px-6 py-14 text-center">
      <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-xl bg-raised text-muted">{icon}</div>
      <div className="text-sm font-semibold">{title}</div>
      {children && <div className="mt-1 max-w-sm text-[13px] text-muted">{children}</div>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}

export function PageHeader({ title, description, actions }: { title: string; description?: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {description && <p className="mt-1 text-sm text-muted">{description}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  )
}

export function Alert({ tone = 'danger', title, children, className }: { tone?: 'danger' | 'warn' | 'info' | 'ok'; title?: React.ReactNode; children?: React.ReactNode; className?: string }) {
  const map = {
    danger: ['border-danger/25 bg-danger/[0.06]', <XCircle key="i" className="h-4 w-4 text-danger" />],
    warn: ['border-warn/30 bg-warn/[0.07]', <AlertTriangle key="i" className="h-4 w-4 text-warn" />],
    info: ['border-accent/25 bg-accent/[0.06]', <Info key="i" className="h-4 w-4 text-accent" />],
    ok: ['border-ok/25 bg-ok/[0.06]', <CheckCircle2 key="i" className="h-4 w-4 text-ok" />],
  } as const
  const [cls, icon] = map[tone]
  return (
    <div className={cx('flex gap-2.5 rounded-lg border px-3 py-2.5 text-[13px]', cls, className)} role={tone === 'danger' ? 'alert' : undefined}>
      <div className="mt-0.5 shrink-0">{icon}</div>
      <div className="min-w-0">
        {title && <div className="font-medium">{title}</div>}
        {children && <div className={cx('text-muted', title ? 'mt-0.5' : '')}>{children}</div>}
      </div>
    </div>
  )
}

// ---------- Modal ----------
const modalStack: number[] = []
let modalSeq = 0

export function Modal({ open, onClose, title, description, children, footer, width = 'max-w-lg', dismissable = true }: {
  open: boolean; onClose: () => void; title: React.ReactNode; description?: React.ReactNode; children: React.ReactNode
  footer?: React.ReactNode; width?: string; dismissable?: boolean
}) {
  const panel = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const prev = document.activeElement as HTMLElement | null
    const id = ++modalSeq
    modalStack.push(id)
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && dismissable && modalStack[modalStack.length - 1] === id) { e.stopPropagation(); onClose() }
    }
    document.addEventListener('keydown', onKey)
    requestAnimationFrame(() => panel.current?.querySelector<HTMLElement>('input:not([type=hidden]),select,textarea,button[data-autofocus]')?.focus())
    return () => {
      document.removeEventListener('keydown', onKey)
      const i = modalStack.indexOf(id)
      if (i >= 0) modalStack.splice(i, 1)
      prev?.focus?.()
    }
  }, [open, onClose, dismissable])
  if (!open) return null
  return createPortal(
    <div className="fixed inset-0 z-50 flex items-end justify-center sm:items-center sm:p-4">
      <div className="absolute inset-0 bg-black/40 backdrop-blur-[2px] animate-fade-in" onClick={() => dismissable && onClose()} />
      <div ref={panel} role="dialog" aria-modal="true"
        className={cx('relative flex max-h-[92vh] w-full flex-col rounded-t-2xl border border-line bg-surface shadow-pop animate-pop-in sm:rounded-2xl', width)}>
        <div className="flex items-start justify-between gap-4 px-5 pb-3 pt-5">
          <div className="min-w-0">
            <h2 className="text-base font-semibold tracking-tight">{title}</h2>
            {description && <p className="mt-0.5 text-[13px] text-muted">{description}</p>}
          </div>
          {dismissable && <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="Close"><X className="h-4 w-4" /></Button>}
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 pb-5 scroll-thin">{children}</div>
        {footer && <div className="flex items-center justify-end gap-2 border-t border-line px-5 py-3">{footer}</div>}
      </div>
    </div>,
    document.body,
  )
}

// Promise-based confirmation dialog.
const confirmStore = createStore<null | { title: string; message: React.ReactNode; confirm: string; danger: boolean; resolve: (v: boolean) => void }>(null)
export function confirmDialog(opts: { title: string; message: React.ReactNode; confirm?: string; danger?: boolean }): Promise<boolean> {
  return new Promise((resolve) => confirmStore.set({ confirm: 'Confirm', danger: false, ...opts, resolve }))
}
export function ConfirmHost() {
  const c = useStore(confirmStore)
  const close = (v: boolean) => { c?.resolve(v); confirmStore.set(null) }
  return (
    <Modal open={!!c} onClose={() => close(false)} title={c?.title} width="max-w-md"
      footer={<>
        <Button onClick={() => close(false)}>Cancel</Button>
        <Button data-autofocus variant={c?.danger ? 'danger' : 'primary'} onClick={() => close(true)}>{c?.confirm}</Button>
      </>}>
      <div className="text-sm text-muted">{c?.message}</div>
    </Modal>
  )
}

// ---------- Toasts ----------
type Toast = { id: number; tone: 'ok' | 'danger' | 'info'; message: string }
const toastStore = createStore<Toast[]>([])
let toastSeq = 0
export function toast(message: string, tone: Toast['tone'] = 'ok') {
  const id = ++toastSeq
  toastStore.set((t) => [...t.slice(-3), { id, tone, message }])
  setTimeout(() => toastStore.set((t) => t.filter((x) => x.id !== id)), tone === 'danger' ? 6000 : 3200)
}
export function ToastHost() {
  const list = useStore(toastStore)
  return createPortal(
    <div className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-[min(360px,calc(100vw-2rem))] flex-col gap-2">
      {list.map((t) => (
        <div key={t.id} className="pointer-events-auto flex items-start gap-2.5 rounded-xl border border-line bg-surface px-3.5 py-3 text-[13px] shadow-pop animate-slide-in">
          {t.tone === 'ok' ? <CheckCircle2 className="mt-px h-4 w-4 shrink-0 text-ok" /> : t.tone === 'danger' ? <XCircle className="mt-px h-4 w-4 shrink-0 text-danger" /> : <Info className="mt-px h-4 w-4 shrink-0 text-accent" />}
          <span className="min-w-0 flex-1">{t.message}</span>
        </div>
      ))}
    </div>,
    document.body,
  )
}

// ---------- Domain visuals ----------
const protoStyle: Record<Protocol, { icon: typeof Terminal; cls: string }> = {
  ssh: { icon: Terminal, cls: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400' },
  rdp: { icon: Monitor, cls: 'bg-sky-500/10 text-sky-600 dark:text-sky-400' },
  vnc: { icon: MonitorSmartphone, cls: 'bg-amber-500/10 text-amber-600 dark:text-amber-400' },
  web: { icon: Globe, cls: 'bg-violet-500/10 text-violet-600 dark:text-violet-400' },
}
export function ProtocolIcon({ protocol, size = 'md' }: { protocol: Protocol; size?: 'sm' | 'md' | 'lg' }) {
  const { icon: Icon, cls } = protoStyle[protocol] || protoStyle.ssh
  const box = { sm: 'h-6 w-6 rounded-md', md: 'h-9 w-9 rounded-lg', lg: 'h-11 w-11 rounded-xl' }[size]
  const ic = { sm: 'h-3.5 w-3.5', md: 'h-[18px] w-[18px]', lg: 'h-5 w-5' }[size]
  return <div className={cx('flex shrink-0 items-center justify-center', box, cls)}><Icon className={ic} /></div>
}

export function StatusDot({ state, className }: { state?: 'online' | 'offline' | 'blocked' | 'unknown' | 'active'; className?: string }) {
  const cls = { online: 'bg-ok', active: 'bg-accent', offline: 'bg-danger', blocked: 'bg-warn', unknown: 'bg-faint' }[state || 'unknown']
  return (
    <span className={cx('relative inline-flex h-2 w-2', className)}>
      {state === 'active' && <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-accent opacity-50" />}
      <span className={cx('relative inline-flex h-2 w-2 rounded-full', cls)} />
    </span>
  )
}

export function Kbd({ children }: { children: React.ReactNode }) {
  return <kbd className="rounded border border-line bg-raised px-1.5 py-px font-mono text-2xs text-muted">{children}</kbd>
}

// Dropdown menu anchored to a trigger.
export function Menu({ trigger, children, align = 'right' }: { trigger: (open: () => void) => React.ReactNode; children: (close: () => void) => React.ReactNode; align?: 'left' | 'right' }) {
  const [open, setOpen] = useState(false)
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false) }
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false) }
    document.addEventListener('mousedown', onDown)
    document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('mousedown', onDown); document.removeEventListener('keydown', onKey) }
  }, [open])
  return (
    <div className="relative" ref={ref}>
      {trigger(() => setOpen((v) => !v))}
      {open && (
        <div className={cx('absolute z-40 mt-1 min-w-[180px] rounded-xl border border-line bg-surface p-1 shadow-pop animate-pop-in', align === 'right' ? 'right-0' : 'left-0')}>
          {children(() => setOpen(false))}
        </div>
      )}
    </div>
  )
}

export function MenuItem({ icon, children, onClick, danger }: { icon?: React.ReactNode; children: React.ReactNode; onClick: () => void; danger?: boolean }) {
  return (
    <button type="button" onClick={onClick}
      className={cx('flex w-full items-center gap-2 rounded-lg px-2.5 py-1.5 text-left text-[13px] transition-colors hover:bg-raised', danger ? 'text-danger' : 'text-fg')}>
      {icon && <span className="text-muted [&>svg]:h-4 [&>svg]:w-4">{icon}</span>}
      {children}
    </button>
  )
}
