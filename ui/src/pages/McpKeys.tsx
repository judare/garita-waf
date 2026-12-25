import { useState } from 'react'
import { api } from '../api'
import { ago } from '../format'
import { act, Field, List, Part, Row, Sheet, Status, Switch, TextButton, toast, useLoad } from '../kit'
import { tr } from '../lang'
import { Snippet } from './AddProject'

type Key = { id: string; name: string; write: boolean; at: number; /** 0 = nunca */ used: number }
type Keys = { url: string; keys: Key[] }

/** Las llaves con que un asistente de IA entra por MCP (`src/cloud/mcp.rs`). */
export function McpKeys() {
  const { value, error, reload } = useLoad<Keys>('mcp-keys', {}, false)
  const [adding, setAdding] = useState(false)
  const [removing, setRemoving] = useState<string | null>(null)
  const remove = async (id: string) => {
    if (await act('remove-mcp-key', { id }, tr('Esa llave ya no sirve', 'That key no longer works'))) await reload()
    setRemoving(null)
  }
  return (
    <section className="mt-10">
      <div className="flex items-start gap-6 pb-3">
        <div className="min-w-0 flex-1">
          <h2 className="text-[17px] font-semibold tracking-[-0.02em]">{tr('Asistentes de IA', 'AI assistants')}</h2>
          <p className="pt-1 text-[13.5px] leading-5 text-ink-3">
            {tr('Conecta Claude Code, Cursor u otro por MCP: consulta los ataques, prueba reglas, bloquea.', 'Connect Claude Code, Cursor or another over MCP: it can look into attacks, try rules and block.')}
          </p>
        </div>
        <TextButton tone="accent" onClick={() => setAdding(true)}>{tr('Crear llave', 'Create key')}</TextButton>
      </div>
      {!value ? (
        <Status loading error={error} empty={null} />
      ) : (
        <List>
          {value.keys.map((k) => (
            <Row key={k.id}>
              <div className="min-w-0 flex-1 text-[12.5px] leading-5 text-ink-3">
                <p className="truncate text-[14px] text-ink">{k.name}</p>
                {k.write ? tr('Ve y cambia', 'Can view and change') : tr('Solo ve', 'View only')} · {k.used ? tr(`usada ${ago(k.used)}`, `used ${ago(k.used)}`) : tr('sin usar', 'never used')}
              </div>
              {removing === k.id ? (
                <>
                  <TextButton tone="bad" onClick={() => void remove(k.id)}>{tr('Sí, quitar', 'Yes, remove')}</TextButton>
                  <TextButton onClick={() => setRemoving(null)}>{tr('No', 'No')}</TextButton>
                </>
              ) : (
                <TextButton onClick={() => setRemoving(k.id)}>{tr('Quitar', 'Remove')}</TextButton>
              )}
            </Row>
          ))}
        </List>
      )}
      {adding && value && <AddKey url={value.url} onClose={() => (setAdding(false), void reload())} />}
    </section>
  )
}

function AddKey({ url, onClose }: { url: string; onClose: () => void }) {
  const [name, setName] = useState('')
  const [write, setWrite] = useState(false)
  const [password, setPassword] = useState('')
  const [key, setKey] = useState<string | null>(null)
  const create = async () => {
    try {
      setKey((await api<{ key: string }>('add-mcp-key', { name, write, password })).key)
    } catch (e) {
      toast((e as Error).message, true)
    }
  }
  return (
    <Sheet title={<h2 className="truncate text-[20px] font-bold tracking-[-0.02em]">{key ? name.trim() : tr('Crear llave', 'Create key')}</h2>} onClose={onClose}>
      {key ? (
        <div className="space-y-4">
          <p className="text-[13.5px] leading-5 text-ink-2">{tr('Cópiala ya: no se vuelve a mostrar. En Claude Code se agrega así:', 'Copy it now: it will not be shown again. In Claude Code, add it like this:')}</p>
          <Snippet label={tr('Terminal', 'Terminal')} lang="shell" text={`claude mcp add --transport http garita ${url} \\\n  --header "Authorization: Bearer ${key}"`} />
          <p className="text-[13.5px] leading-5 text-ink-2">{tr('En los demás, la dirección y un encabezado:', 'In others, the address and a header:')}</p>
          <Snippet label="MCP" lang="shell" text={`${url}\nAuthorization: Bearer ${key}`} />
        </div>
      ) : (
        <form onSubmit={(e) => (e.preventDefault(), void create())} className="space-y-6">
          <Part label={tr('Nombre', 'Name')}>
            <Field autoFocus maxLength={60} placeholder="Claude Code" value={name} onChange={(e) => setName(e.target.value)} className="w-full border-b border-fill/[.14]" />
          </Part>
          <Switch on={write} onChange={setWrite}>
            {tr('También puede cambiar', 'It can also make changes')}
            <span className="block text-[12.5px] text-ink-3">{tr('Bloquear, crear reglas y tocar ajustes. Sin esto, solo ve', 'Block, create rules and edit settings. Without this, it only views')}</span>
          </Switch>
          <Part label={tr('Tu contraseña', 'Your password')}>
            <Field type="password" aria-label={tr('Tu contraseña', 'Your password')} autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} className="w-full border-b border-fill/[.14]" />
          </Part>
          <p className="text-[13px] leading-5 text-ink-3">{tr('Lo que el asistente consulte (IP, rutas, cuentas) le llega a su proveedor de IA.', 'Whatever the assistant looks up (IPs, routes, accounts) reaches its AI provider.')}</p>
          <div className="-ml-2.5">
            <TextButton submit tone="accent" disabled={!name.trim() || !password}>{tr('Crear', 'Create')}</TextButton>
          </div>
        </form>
      )}
    </Sheet>
  )
}
