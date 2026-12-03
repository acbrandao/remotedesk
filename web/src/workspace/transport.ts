// Browser-side transports. Both carry the same frame stream to and from
// the authenticated tunnel endpoint on this origin:
//   text  "#{json}"  control messages
//   text  other      Guacamole instructions
//   binary           terminal bytes
// WebSocket is preferred; HTTP long-polling is the fallback for proxies that
// do not pass WebSocket upgrades.
import { getCsrf, request } from '../lib/api'

export type Frame = string | Uint8Array

export interface OpenRequest {
  connection_id: number
  resume?: string
  width?: number
  height?: number
  dpi?: number
  cols?: number
  rows?: number
  audio?: string[]
  image?: string[]
  timezone?: string
}

export interface CloseInfo { opened: boolean; detail: string }

export interface Transport {
  readonly kind: 'websocket' | 'http'
  send(f: Frame): void
  close(): void
  onframe: (f: Frame) => void
  onclose: (info: CloseInfo) => void
}

const dec = new TextDecoder()

/** Opens a WebSocket transport; rejects if the socket never opens. */
export function openWebSocket(req: OpenRequest, timeoutMs = 10000): Promise<Transport> {
  return new Promise((resolve, reject) => {
    const scheme = location.protocol === 'https:' ? 'wss:' : 'ws:'
    let ws: WebSocket
    try {
      ws = new WebSocket(`${scheme}//${location.host}/api/tunnel/ws`)
    } catch (e) {
      reject(new Error('WebSocket construction failed: ' + (e as Error).message))
      return
    }
    ws.binaryType = 'arraybuffer'
    let opened = false
    let closedByUs = false
    const timer = setTimeout(() => { if (!opened) { ws.close(); reject(new Error(`WebSocket did not open within ${timeoutMs / 1000}s`)) } }, timeoutMs)
    const t: Transport = {
      kind: 'websocket',
      send(f) { if (ws.readyState === WebSocket.OPEN) ws.send(f) },
      close() { closedByUs = true; try { ws.close(1000) } catch { /* already closed */ } },
      onframe: () => {},
      onclose: () => {},
    }
    ws.onopen = () => {
      opened = true
      clearTimeout(timer)
      ws.send('#' + JSON.stringify({ t: 'open', csrf: getCsrf(), ...req }))
      resolve(t)
    }
    ws.onmessage = (ev) => t.onframe(typeof ev.data === 'string' ? ev.data : new Uint8Array(ev.data as ArrayBuffer))
    ws.onclose = (ev) => {
      clearTimeout(timer)
      if (!opened) { reject(new Error(`WebSocket closed before opening (code ${ev.code})`)); return }
      if (!closedByUs) t.onclose({ opened: true, detail: `WebSocket closed (code ${ev.code}${ev.reason ? ', ' + ev.reason : ''})` })
    }
    ws.onerror = () => { /* onclose follows with the details */ }
  })
}

/** Opens an HTTP long-polling transport. */
export async function openHttp(req: OpenRequest): Promise<Transport> {
  const res = await request<{ tid?: string; refused?: string }>('POST', '/api/tunnel/http/open', req)
  let closed = false
  const queue: Frame[] = []
  let writing = false
  const t: Transport = {
    kind: 'http',
    send(f) {
      if (closed) return
      queue.push(f)
      if (!writing) void flush()
    },
    close() { closed = true },
    onframe: () => {},
    onclose: () => {},
  }
  if (res.refused) {
    // Deliver the refusal like a WebSocket would, then end.
    setTimeout(() => { t.onframe(res.refused!); closed = true }, 0)
    return t
  }
  const base = `/api/tunnel/http/${res.tid}`
  const fail = (detail: string) => { if (!closed) { closed = true; t.onclose({ opened: true, detail }) } }

  async function flush() {
    writing = true
    while (queue.length && !closed) {
      const batch = queue.splice(0, 200).map((f) => typeof f === 'string' ? f : 'b' + toBase64(f))
      try { await request('POST', base + '/write', batch) } catch (e) { fail('HTTP tunnel write failed: ' + (e as Error).message); break }
    }
    writing = false
  }
  ;(async () => {
    while (!closed) {
      let frames: string[]
      try { frames = await request<string[]>('GET', base + '/read') } catch (e) { fail('HTTP tunnel read failed: ' + (e as Error).message); return }
      if (!frames.length && !closed) t.onframe('#{"t":"ka"}') // an empty poll still proves the path is alive
      for (const f of frames) {
        if (closed) return
        if (f === '!') { closed = true; return }
        t.onframe(f.startsWith('b') ? fromBase64(f.slice(1)) : f)
      }
    }
  })()
  return t
}

function toBase64(b: Uint8Array): string {
  let s = ''
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000))
  return btoa(s)
}
function fromBase64(s: string): Uint8Array {
  const bin = atob(s)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export const frameText = (f: Frame) => (typeof f === 'string' ? f : dec.decode(f))

// ---------- Guacamole instruction codec ----------
// Element lengths count Unicode code points (as guacd does), not UTF-16 units.

export function encodeInstruction(elements: (string | number)[]): string {
  let out = ''
  for (let i = 0; i < elements.length; i++) {
    const v = String(elements[i])
    let n = 0
    for (let j = 0; j < v.length; j++) {
      const c = v.charCodeAt(j)
      if (c >= 0xd800 && c <= 0xdbff && j + 1 < v.length) j++
      n++
    }
    out += (i ? ',' : '') + n + '.' + v
  }
  return out + ';'
}

export class InstructionParser {
  private buf = ''
  oninstruction: (opcode: string, args: string[]) => void = () => {}

  reset() { this.buf = '' }

  receive(data: string) {
    this.buf = this.buf ? this.buf + data : data
    let pos = 0
    const buf = this.buf
    outer: while (pos < buf.length) {
      const elements: string[] = []
      let i = pos
      for (;;) {
        const dot = buf.indexOf('.', i)
        if (dot < 0) break outer
        const len = parseInt(buf.substring(i, dot), 10)
        if (isNaN(len)) throw new Error('Malformed instruction from gateway')
        let end = dot + 1 + len // UTF-16 units; extend for surrogate pairs
        for (let k = dot + 1; k < end && k < buf.length; k++) {
          const c = buf.charCodeAt(k)
          if (c >= 0xd800 && c <= 0xdbff) end++
        }
        if (end >= buf.length) break outer
        elements.push(buf.substring(dot + 1, end))
        const term = buf[end]
        i = end + 1
        if (term === ';') break
        if (term !== ',') throw new Error('Malformed instruction from gateway')
      }
      pos = i
      this.oninstruction(elements[0], elements.slice(1))
    }
    this.buf = buf.substring(pos)
  }
}
