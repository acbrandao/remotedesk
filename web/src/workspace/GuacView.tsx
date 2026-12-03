// RDP/VNC display: guacamole-common-js renders the remote screen and
// captures input; its instruction stream travels over the session transport.
import { forwardRef, useEffect, useImperativeHandle, useRef, useState } from 'react'
import Guacamole from 'guacamole-common-js'
import type { SessionController } from './controller'
import { encodeInstruction, InstructionParser, frameText } from './transport'
import { startPreviewCapture } from './preview'
import { hasClipboardApi } from '../lib/clipboard'

export type ScaleMode = 'fit' | 'actual'

export interface GuacHandle {
  sendKeys(keysyms: number[]): void
  sendClipboard(text: string): void
  setScale(mode: ScaleMode): void
  focus(): void
  remoteClipboard: string
}

function utf8Base64(s: string): string {
  let bin = ''
  new TextEncoder().encode(s).forEach((b) => { bin += String.fromCharCode(b) })
  return btoa(bin)
}

/** Wraps the session controller in the Guacamole.Tunnel interface. */
function frameTunnel(ctrl: SessionController) {
  const tunnel = new Guacamole.Tunnel()
  tunnel.connect = () => tunnel.setState(Guacamole.Tunnel.State.OPEN)
  tunnel.disconnect = () => tunnel.setState(Guacamole.Tunnel.State.CLOSED)
  tunnel.sendMessage = (...elements: (string | number)[]) => ctrl.send(encodeInstruction(elements))
  return tunnel
}

export const GuacView = forwardRef<GuacHandle, { ctrl: SessionController; active: boolean; onClipboard: (text: string) => void }>(
  function GuacView({ ctrl, active, onClipboard }, ref) {
    const outer = useRef<HTMLDivElement>(null)
    const host = useRef<HTMLDivElement>(null)
    const client = useRef<any>(null)
    const scaleMode = useRef<ScaleMode>('fit')
    const remoteClip = useRef('')
    const [, force] = useState(0)
    const opts = ctrl.conn.options || {}
    const fixedSize = Number(opts.width) > 0 && Number(opts.height) > 0
    const dynamic = ctrl.conn.protocol === 'rdp' && opts.dynamic_resize !== false && !fixedSize
    const onClipRef = useRef(onClipboard)
    onClipRef.current = onClipboard

    const dpr = () => Math.min(2, window.devicePixelRatio || 1)

    const rescale = () => {
      const c = client.current
      const el = outer.current
      if (!c || !el) return
      const display = c.getDisplay()
      const w = display.getWidth(), h = display.getHeight()
      if (!w || !h) return
      const s = scaleMode.current === 'fit' ? Math.min(el.clientWidth / w, el.clientHeight / h) : 1 / dpr()
      display.scale(s)
    }

    const sendSize = () => {
      const el = outer.current
      if (!client.current || !el || !dynamic || !el.clientWidth) return
      const r = dpr()
      client.current.sendSize(Math.min(3840, Math.round(el.clientWidth * r)), Math.min(2160, Math.round(el.clientHeight * r)))
    }

    useImperativeHandle(ref, () => ({
      sendKeys(keysyms) {
        const c = client.current
        if (!c) return
        keysyms.forEach((k) => c.sendKeyEvent(1, k))
        ;[...keysyms].reverse().forEach((k) => c.sendKeyEvent(0, k))
        host.current?.focus()
      },
      sendClipboard(text) {
        const c = client.current
        if (!c) return
        const stream = c.createClipboardStream('text/plain')
        const writer = new Guacamole.StringWriter(stream)
        writer.sendText(text)
        writer.sendEnd()
      },
      setScale(mode) { scaleMode.current = mode; rescale(); force((n) => n + 1) },
      focus() { host.current?.focus() },
      get remoteClipboard() { return remoteClip.current },
    }))

    useEffect(() => {
      const parser = new InstructionParser()
      let tunnel: any = null
      let keyboard: any = null
      let mouse: any = null
      let touch: any = null
      let nextStream = 4000 // output stream indices well clear of the client's own

      const teardown = () => {
        try { keyboard?.reset() } catch { /* ignore */ }
        if (keyboard) { keyboard.onkeydown = keyboard.onkeyup = null }
        keyboard = mouse = touch = null
        if (client.current) {
          try { client.current.disconnect() } catch { /* ignore */ }
          const el = client.current.getDisplay().getElement()
          el.parentNode?.removeChild(el)
          client.current = null
        }
      }

      const build = () => {
        teardown()
        tunnel = frameTunnel(ctrl)
        parser.oninstruction = (op, args) => tunnel.oninstruction?.(op, args)
        const c = new Guacamole.Client(tunnel)
        client.current = c
        const display = c.getDisplay()
        const el = display.getElement()
        host.current!.appendChild(el)
        display.onresize = () => rescale()

        mouse = new Guacamole.Mouse(el)
        const sendMouse = (e: any) => c.sendMouseState(e.state, true)
        mouse.onEach(['mousedown', 'mousemove', 'mouseup'], sendMouse)
        try {
          touch = new Guacamole.Mouse.Touchscreen(el)
          touch.onEach(['mousedown', 'mousemove', 'mouseup'], sendMouse)
        } catch { /* touch not supported */ }
        // The remote cursor is drawn locally for responsiveness.
        if (opts.cursor !== 'remote') display.showCursor(true)

        keyboard = new Guacamole.Keyboard(host.current)
        keyboard.onkeydown = (keysym: number) => { c.sendKeyEvent(1, keysym); return false }
        keyboard.onkeyup = (keysym: number) => { c.sendKeyEvent(0, keysym) }

        c.onclipboard = (stream: any, mimetype: string) => {
          if (!/^text\//.test(mimetype)) return
          const reader = new Guacamole.StringReader(stream)
          let data = ''
          reader.ontext = (t: string) => { data += t }
          reader.onend = () => {
            remoteClip.current = data
            onClipRef.current(data)
            // Mirror into the local clipboard when the browser allows it.
            if (hasClipboardApi() && document.hasFocus()) navigator.clipboard.writeText(data).catch(() => { /* panel shows it */ })
          }
        }
        // guacd asks for credentials that were not stored ("ask every time").
        c.onrequired = (params: string[]) => {
          const labels: Record<string, string> = { username: 'Username', password: 'Password', domain: 'Domain' }
          ctrl.promptLocal(
            { title: ctrl.conn.hostname, fields: params.map((p) => ({ name: p, label: labels[p] || p, secret: p === 'password' })) },
            (values) => {
              if (!values) return
              for (const p of params) {
                // Sent directly: the client is not "connected" until guacd finishes logging in.
                const idx = nextStream++
                ctrl.sendDuringSetup(encodeInstruction(['argv', idx, 'text/plain', p]))
                ctrl.sendDuringSetup(encodeInstruction(['blob', idx, utf8Base64(values[p] || '')]))
                ctrl.sendDuringSetup(encodeInstruction(['end', idx]))
              }
            })
        }
        c.connect()
      }

      build()
      let resizeTimer = 0
      const ro = new ResizeObserver(() => {
        rescale()
        clearTimeout(resizeTimer)
        resizeTimer = window.setTimeout(sendSize, 350)
      })
      ro.observe(outer.current!)

      const unbind = ctrl.bind({
        openParams() {
          const el = outer.current!
          const r = dpr()
          return {
            width: Math.min(3840, Math.round((el.clientWidth || 1280) * r)),
            height: Math.min(2160, Math.round((el.clientHeight || 800) * r)),
            dpi: Math.round(96 * r),
            audio: opts.disable_audio ? [] : Guacamole.AudioPlayer.getSupportedTypes(),
            image: ['image/jpeg', 'image/png', 'image/webp'],
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
          }
        },
        onData(f) {
          try { parser.receive(frameText(f)) } catch (e) { console.error(e) }
        },
        onNewSession() {
          parser.reset() // a fresh client gets a fresh display
          build()
        },
        onConnected() {
          rescale()
          host.current?.focus()
        },
      })

      // Pull the local clipboard into the session when the display gains
      // focus, if the user has already granted clipboard permission.
      const onFocus = async () => {
        try {
          if (!hasClipboardApi()) return
          const perm = await navigator.permissions?.query({ name: 'clipboard-read' as PermissionName })
          if (perm?.state !== 'granted') return
          const text = await navigator.clipboard.readText()
          if (text && text !== remoteClip.current && client.current) {
            remoteClip.current = text
            const stream = client.current.createClipboardStream('text/plain')
            const w = new Guacamole.StringWriter(stream)
            w.sendText(text)
            w.sendEnd()
          }
        } catch { /* not permitted */ }
      }
      const h = host.current!
      h.addEventListener('focus', onFocus)
      // Composite of every layer, i.e. exactly what the remote screen shows.
      const stopPreview = startPreviewCapture(ctrl, () => client.current?.getDisplay().flatten() ?? null)
      return () => { stopPreview(); h.removeEventListener('focus', onFocus); unbind(); ro.disconnect(); teardown() }
      // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [ctrl])

    useEffect(() => {
      if (active) requestAnimationFrame(() => { rescale(); host.current?.focus() })
    })

    return (
      <div ref={outer} className="relative flex h-full w-full items-center justify-center overflow-auto bg-black">
        <div ref={host} tabIndex={0} className="guac-host outline-none"
          onMouseDown={() => host.current?.focus()} onContextMenu={(e) => e.preventDefault()} />
      </div>
    )
  })
