// Clipboard helpers that also work on plain-HTTP pages. Browsers only expose
// navigator.clipboard in secure contexts (HTTPS or localhost); elsewhere,
// copying falls back to document.execCommand('copy') inside the user's click
// or key press, and reading the clipboard is impossible, so callers offer a
// native paste (Ctrl+V into a field) instead.

/** True when the async Clipboard API can be used on this page. */
export const hasClipboardApi = () => window.isSecureContext && !!navigator.clipboard

/**
 * Copies text. Call it directly from a click or key handler: on HTTP pages
 * the fallback only works while that user gesture is still active.
 */
export async function copyText(text: string): Promise<boolean> {
  if (!text) return false
  if (hasClipboardApi()) {
    try { await navigator.clipboard.writeText(text); return true } catch { /* fall back */ }
  }
  return execCopy(text)
}

function execCopy(text: string): boolean {
  const ta = document.createElement('textarea')
  ta.value = text
  ta.setAttribute('readonly', '')
  ta.style.cssText = 'position:fixed;top:0;left:0;width:1px;height:1px;opacity:0;pointer-events:none'
  const prev = document.activeElement as HTMLElement | null
  document.body.appendChild(ta)
  ta.select()
  let ok = false
  try { ok = document.execCommand('copy') } catch { ok = false }
  ta.remove()
  prev?.focus({ preventScroll: true })
  return ok
}

/** Reads clipboard text, or null when the browser does not allow it here. */
export async function readText(): Promise<string | null> {
  if (!hasClipboardApi() || !navigator.clipboard.readText) return null
  try { return await navigator.clipboard.readText() } catch { return null }
}
