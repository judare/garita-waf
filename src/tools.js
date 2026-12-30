// Lo que puede usar el código de un proyecto. `n` es lo que hace Rust (`tools.rs`): los cuerpos viven allá y aquí solo va
// su número, así que uno de 10 MB no entra a JavaScript.
(n) => {
  class Bytes {
    #i
    constructor(i) { this.#i = i }
    static at(b) { return b.#i }
    static is(b) { return typeof b === 'object' && b !== null && #i in b }
    get length() { return n.length(this.#i) }
    text() { return n.text(this.#i) }
    json() { return JSON.parse(this.text()) }
    isJson() { return n.isJson(this.#i) }
    startsWith(text) { return n.startsWith(this.#i, String(text)) }
    split(mark) { return n.split(this.#i, String(mark)).map((i) => new Bytes(i)) }
    slice(from = 0, to = this.length) { return new Bytes(n.slice(this.#i, from, to)) }
    toBase64url() { return new Bytes(n.encode(this.#i)) }
    fromBase64url() { return new Bytes(n.decode(this.#i)) }
    toHex() { return n.hex(this.#i) }
    toString() { return this.text() }
  }
  const as = (part) => Bytes.is(part) ? Bytes.at(part) : n.fromText(String(part ?? ''))
  const bytes = (...parts) => new Bytes(n.join(parts.map(as)))
  const crypto = Object.freeze({
    sha256: (data) => new Bytes(n.sha256(as(data))),
    random: (length) => new Bytes(n.random(length)),
    xor: (data, generator, seed) => new Bytes(n.xor(as(data), String(generator), as(seed))),
  })

  const shelf = (owner) => Object.freeze({
    get: (name) => { const v = n.memoryGet(owner, String(name)); return v == null ? undefined : JSON.parse(v) },
    set: (name, value, seconds) => {
      const json = JSON.stringify(value)
      if (json === undefined) throw new Error('memory: ese valor no se puede guardar')
      n.memorySet(owner, String(name), json, Number(seconds))
    },
    add: (name, by, seconds) => {
      const [total, expiresIn] = n.memoryAdd(owner, String(name), Number(by), Number(seconds))
      return { total, expiresIn }
    },
    delete: (name) => { n.memoryDelete(owner, String(name)) },
  })
  const of = (kind) => { const owner = n.owner(kind); return owner == null ? null : shelf(owner) }
  const memory = Object.freeze({
    get ip() { return of('ip') },
    get user() { return of('user') },
    get client() { return of('client') },
    key: (name, value) => shelf(`key ${name} ${value}`),
  })

  const secrets = Object.freeze({
    get: (name) => {
      const value = n.secret(String(name))
      if (value == null) throw new Error(`No existe el secreto ${name}`)
      return value
    },
  })

  class Reply { constructor(status, body, headers) { Object.assign(this, { status, body, headers }) } }
  const respond = (status, body = '', headers = {}) => new Reply(status, body, headers)

  // un cuerpo de vuelta: su número, o -1 si no hay
  const back = (body) => body === null || body === undefined ? -1 : as(body)
  const said = (value) => ({ ...value, headers: JSON.stringify(value.headers) })
  const text = (s) => { try { return decodeURIComponent(s.replaceAll('+', ' ')) } catch { return s } }
  const open = (raw, body) => {
    const r = JSON.parse(raw)
    const at = r.url.indexOf('?')
    r.path = at < 0 ? r.url : r.url.slice(0, at)
    r.query = {}
    for (const part of at < 0 ? [] : r.url.slice(at + 1).split('&')) {
      if (!part) continue
      const i = part.indexOf('=')
      r.query[text(i < 0 ? part : part.slice(0, i))] = i < 0 ? '' : text(part.slice(i + 1))
    }
    r.userAgent = r.headers['user-agent'] || ''
    r.body = body < 0 ? null : new Bytes(body)
    r.state ??= {}
    return r
  }
  const plain = (out, name) => {
    if (out !== undefined) throw new Error(`${name} devolvió algo que no es respond(…)`)
  }

  const onRequest = (run, raw, body) => {
    const r = open(raw, body)
    r.readResponse = false
    const out = run(r)
    if (out instanceof Reply) {
      if (!Number.isInteger(out.status) || out.status < 200 || out.status > 599) throw new Error('respond: el estado va de 200 a 599')
      const raw = Bytes.is(out.body) || typeof out.body === 'string'
      const headers = { 'content-type': raw ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8' }
      for (const [name, value] of Object.entries(out.headers)) headers[name.toLowerCase()] = value
      return said({ status: out.status, headers, body: back(raw ? out.body : JSON.stringify(out.body)), state: JSON.stringify(r.state) ?? '{}', read: false })
    }
    plain(out, 'onRequest')
    return said({ status: 0, headers: r.headers, body: back(r.body), state: JSON.stringify(r.state) ?? '{}', read: r.readResponse === true })
  }
  const onResponse = (run, raw, answer, body) => {
    const a = JSON.parse(answer)
    a.body = body < 0 ? null : new Bytes(body)
    plain(run(open(raw, -1), a), 'onResponse')
    if (a.aborted) return said({ status: 0, headers: {}, body: -1, state: '{}', read: false })
    if (!Number.isInteger(a.status) || a.status < 200 || a.status > 599) throw new Error('response.status va de 200 a 599')
    return said({ status: a.status, headers: a.headers, body: back(a.body), state: '{}', read: false })
  }
  return { bytes, crypto, memory, secrets, respond, onRequest, onResponse }
}
