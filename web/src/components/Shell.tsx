// Application frame: persistent sidebar + central workspace.
import { useState } from 'react'
import { Activity, History, LayoutDashboard, LogOut, Menu as MenuIcon, MonitorPlay, Moon, PanelLeftClose, PanelLeftOpen, Server, Settings, Shield, Star, Sun, X } from 'lucide-react'
import { signOut, useApp } from '../App'
import { navigate } from '../lib/router'
import { isDark, setTheme, useTheme } from '../lib/theme'
import { cx } from './ui'
import { activateTab, useTabs } from '../workspace/tabs'
import { useCtrl } from '../workspace/Workspace'
import type { Tab } from '../workspace/tabs'

export function Logo({ className, compact }: { className?: string; compact?: boolean }) {
  return (
    <div className={cx('flex items-center gap-2.5', className)}>
      <img src="/favicon.svg" alt="" className="h-7 w-7 shrink-0 rounded-lg" />
      {!compact && <span className="text-[15px] font-semibold tracking-tight">RemoteDesk</span>}
    </div>
  )
}

function OpenSession({ tab, compact }: { tab: Tab; compact: boolean }) {
  const s = useCtrl(tab.ctrl)
  const tone = s.stage === 'connected' ? 'bg-ok' : s.stage === 'failed' ? 'bg-danger' : s.stage === 'disconnected' ? 'bg-faint' : 'bg-warn animate-pulse'
  return (
    <button onClick={() => activateTab(tab.key)} title={tab.ctrl.conn.name}
      className={cx('flex w-full items-center gap-2.5 rounded-lg py-1.5 text-left text-[13px] text-muted transition-colors hover:bg-raised hover:text-fg', compact ? 'justify-center px-0' : 'px-2.5')}>
      <span className={cx('h-1.5 w-1.5 shrink-0 rounded-full', tone)} />
      {!compact && <span className="truncate">{tab.ctrl.conn.name}</span>}
    </button>
  )
}

export function Shell({ path, children }: { path: string; children: React.ReactNode }) {
  const { user, connections } = useApp()
  const { tabs } = useTabs()
  const [mobileOpen, setMobileOpen] = useState(false)
  const [collapsed, setCollapsedState] = useState(() => localStorage.getItem('rd.sidebar') === 'collapsed')
  const setCollapsed = (v: boolean) => { localStorage.setItem('rd.sidebar', v ? 'collapsed' : 'open'); setCollapsedState(v) }
  useTheme()
  const favCount = connections.filter((c) => c.is_favorite).length

  const items = [
    { to: '/', label: 'Dashboard', icon: LayoutDashboard },
    { to: '/connections', label: 'My Connections', icon: Server, count: connections.length },
    { to: '/sessions', label: 'Recent Sessions', icon: History },
    { to: '/favorites', label: 'Favorites', icon: Star, count: favCount },
    { to: '/activity', label: 'Activity Log', icon: Activity },
    { to: '/account', label: 'Account Settings', icon: Settings },
    ...(user?.role === 'admin' ? [{ to: '/admin', label: 'Administration', icon: Shield }] : []),
  ]
  const go = (to: string) => { navigate(to); setMobileOpen(false) }

  const iconBtn = 'rounded-md p-1.5 text-muted hover:bg-raised hover:text-fg'
  const sidebar = (compact: boolean, mobile: boolean) => (
    <div className="flex h-full flex-col">
      <div className={cx('flex h-14 items-center', compact ? 'justify-center' : 'justify-between pl-4 pr-2')}>
        <button onClick={() => go('/')} title="RemoteDesk"><Logo compact={compact} /></button>
        {mobile
          ? <button className={iconBtn} onClick={() => setMobileOpen(false)} aria-label="Close menu"><X className="h-4 w-4" /></button>
          : !compact && <button className={iconBtn} onClick={() => setCollapsed(true)} title="Collapse sidebar" aria-label="Collapse sidebar"><PanelLeftClose className="h-4 w-4" /></button>}
      </div>
      <nav className={cx('flex-1 space-y-0.5 overflow-y-auto py-1 scroll-thin', compact ? 'px-1.5' : 'px-2')}>
        {items.map((it) => {
          const active = path === it.to
          return (
            <button key={it.to} onClick={() => go(it.to)} aria-current={active ? 'page' : undefined} title={compact ? it.label : undefined} aria-label={it.label}
              className={cx('relative flex w-full items-center gap-2.5 rounded-lg py-[7px] text-[13px] font-medium transition-colors',
                compact ? 'justify-center px-0' : 'px-2.5',
                active ? 'bg-raised text-fg' : 'text-muted hover:bg-raised/60 hover:text-fg')}>
              <it.icon className={cx('h-4 w-4 shrink-0', active && 'text-accent')} />
              {!compact && <span className="flex-1 truncate text-left">{it.label}</span>}
              {!compact && !!it.count && <span className="text-2xs tabular-nums text-faint">{it.count}</span>}
            </button>
          )
        })}
        {tabs.length > 0 && (
          <div className={compact ? 'mt-3 border-t border-line pt-3' : 'pt-5'}>
            {!compact && (
              <div className="flex items-center gap-1.5 px-2.5 pb-1.5 text-2xs font-semibold uppercase tracking-wider text-faint">
                <MonitorPlay className="h-3 w-3" /> Open sessions
              </div>
            )}
            {tabs.map((t) => <OpenSession key={t.key} tab={t} compact={compact} />)}
          </div>
        )}
      </nav>
      <div className="border-t border-line p-2">
        {compact ? (
          <div className="flex flex-col items-center gap-1">
            <button className={iconBtn} onClick={() => setCollapsed(false)} title="Expand sidebar" aria-label="Expand sidebar"><PanelLeftOpen className="h-4 w-4" /></button>
            <button className={iconBtn} title="Toggle theme" aria-label="Toggle theme" onClick={() => setTheme(isDark() ? 'light' : 'dark')}>{isDark() ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}</button>
            <button className={iconBtn} title="Sign out" aria-label="Sign out" onClick={() => void signOut()}><LogOut className="h-4 w-4" /></button>
            <div className="mt-1 flex h-7 w-7 items-center justify-center rounded-full bg-accent/15 text-xs font-semibold uppercase text-accent" title={user?.username}>{user?.username.slice(0, 1)}</div>
          </div>
        ) : (
          <div className="flex items-center gap-2 rounded-lg px-1.5 py-1.5">
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-accent/15 text-xs font-semibold uppercase text-accent">{user?.username.slice(0, 1)}</div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-[13px] font-medium">{user?.username}</div>
              <div className="truncate text-2xs text-faint">{user?.role === 'admin' ? 'Administrator' : user?.email}</div>
            </div>
            <button title="Toggle theme" aria-label="Toggle theme" className={iconBtn} onClick={() => setTheme(isDark() ? 'light' : 'dark')}>
              {isDark() ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </button>
            <button title="Sign out" aria-label="Sign out" className={iconBtn} onClick={() => void signOut()}><LogOut className="h-4 w-4" /></button>
          </div>
        )}
      </div>
    </div>
  )

  return (
    <div className="flex h-full">
      <aside className={cx('hidden shrink-0 border-r border-line bg-surface transition-[width] duration-150 md:block', collapsed ? 'w-14' : 'w-52')}>{sidebar(collapsed, false)}</aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-40 md:hidden">
          <div className="absolute inset-0 bg-black/40 animate-fade-in" onClick={() => setMobileOpen(false)} />
          <aside className="absolute inset-y-0 left-0 w-60 border-r border-line bg-surface shadow-pop animate-slide-in">{sidebar(false, true)}</aside>
        </div>
      )}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center gap-3 border-b border-line bg-surface px-4 md:hidden">
          <button className="rounded-md p-1.5 text-muted hover:bg-raised" onClick={() => setMobileOpen(true)} aria-label="Open menu"><MenuIcon className="h-5 w-5" /></button>
          <Logo />
        </header>
        <main className="min-h-0 flex-1 overflow-y-auto scroll-thin">
          <div className="mx-auto w-full max-w-7xl px-4 py-6 sm:px-6 lg:px-8">{children}</div>
        </main>
      </div>
    </div>
  )
}
