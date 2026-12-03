import { createStore, useStore } from './store'

export type Theme = 'light' | 'dark' | 'system'
const media = window.matchMedia('(prefers-color-scheme: dark)')
const themeStore = createStore<Theme>((localStorage.getItem('rd.theme') as Theme) || 'system')

function apply() {
  const t = themeStore.get()
  document.documentElement.classList.toggle('dark', t === 'dark' || (t === 'system' && media.matches))
}
media.addEventListener('change', apply)

export function setTheme(t: Theme) {
  localStorage.setItem('rd.theme', t)
  themeStore.set(t)
  apply()
}
export const useTheme = () => useStore(themeStore)
export const isDark = () => document.documentElement.classList.contains('dark')
