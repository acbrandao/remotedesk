// Tiny history-API router: the app has a handful of top-level pages.
import { createStore, useStore } from './store'

const pathStore = createStore(window.location.pathname)
window.addEventListener('popstate', () => pathStore.set(window.location.pathname))

export function navigate(path: string, replace = false) {
  if (path === window.location.pathname) return
  if (replace) history.replaceState(null, '', path)
  else history.pushState(null, '', path)
  pathStore.set(path)
}

export const usePath = () => useStore(pathStore)
