import { autocompletion, closeBrackets, closeBracketsKeymap, completionKeymap, type CompletionContext } from '@codemirror/autocomplete'
import { defaultKeymap, history, historyKeymap, indentWithTab } from '@codemirror/commands'
import { javascript } from '@codemirror/lang-javascript'
import { bracketMatching, HighlightStyle, indentOnInput, syntaxHighlighting } from '@codemirror/language'
import { setDiagnostics } from '@codemirror/lint'
import { EditorState } from '@codemirror/state'
import { drawSelection, EditorView, highlightActiveLine, keymap, lineNumbers, placeholder } from '@codemirror/view'
import { tags as t } from '@lezer/highlight'
import { useEffect, useImperativeHandle, useRef, type Ref } from 'react'
import type { Fault } from '../api'
import { FIELDS, HOOK_TOOLS, TOOLS, userFields } from '../ruleCode'
import { tr } from '../lang'

export type CodeApi = { insert: (text: string) => void }

const colors = HighlightStyle.define([
  { tag: [t.keyword, t.controlKeyword, t.operatorKeyword, t.definitionKeyword], color: 'var(--code-word)', fontWeight: '600' },
  { tag: [t.string, t.special(t.string)], color: 'var(--code-text)' },
  { tag: t.regexp, color: 'var(--code-regexp)' },
  { tag: [t.number, t.bool, t.null], color: 'var(--code-number)' },
  { tag: [t.function(t.variableName), t.function(t.propertyName)], color: 'var(--code-call)' },
  { tag: t.propertyName, color: 'var(--code-name)' },
  { tag: [t.variableName, t.definition(t.variableName)], color: 'var(--ink)' },
  { tag: [t.operator, t.punctuation, t.bracket], color: 'var(--ink-2)' },
  { tag: t.comment, color: 'var(--code-note)', fontStyle: 'italic' },
])

const theme = EditorView.theme(
  {
    '&': { color: 'var(--ink)', backgroundColor: 'transparent', fontSize: '13.5px' },
    '&.cm-focused': { outline: 'none' },
    '.cm-scroller': { fontFamily: "ui-monospace, 'SF Mono', Menlo, Consolas, monospace", lineHeight: '1.65' },
    '.cm-content': { padding: '14px 0', caretColor: 'var(--accent)', minHeight: '230px' },
    '.cm-line': { padding: '0 18px 0 8px' },
    '.cm-cursor': { borderLeftColor: 'var(--accent)', borderLeftWidth: '2px' },
    '.cm-gutters': { backgroundColor: 'transparent', color: 'var(--ink-4)', border: 'none', paddingLeft: '8px' },
    '.cm-activeLineGutter': { backgroundColor: 'transparent', color: 'var(--ink-2)' },
    '.cm-activeLine': { backgroundColor: 'color-mix(in srgb, var(--fill) 4%, transparent)' },
    '&.cm-focused .cm-selectionBackground, .cm-selectionBackground': { backgroundColor: 'color-mix(in srgb, var(--accent) 32%, transparent) !important' },
    '.cm-matchingBracket': { backgroundColor: 'color-mix(in srgb, var(--fill) 16%, transparent) !important', outline: 'none' },
    '.cm-placeholder': { color: 'var(--ink-4)' },
    '.cm-lintRange-error': { backgroundImage: 'none', textDecoration: 'underline wavy var(--bad)', textUnderlineOffset: '4px' },
    '.cm-tooltip': { backgroundColor: 'var(--panel)', border: 'none', borderRadius: '12px', boxShadow: '0 0 0 .5px var(--edge), 0 16px 40px var(--shade)', overflow: 'hidden' },
    '.cm-tooltip-lint': { padding: '6px 4px' },
    '.cm-diagnostic-error': { borderLeft: 'none' },
    '.cm-tooltip-autocomplete > ul': { fontFamily: "ui-monospace, 'SF Mono', Menlo, monospace", maxHeight: '220px', padding: '5px' },
    '.cm-tooltip-autocomplete > ul > li': { padding: '4px 10px !important', borderRadius: '7px', lineHeight: '1.5' },
    '.cm-tooltip-autocomplete > ul > li[aria-selected]': { backgroundColor: 'var(--accent)', color: '#fff' },
    '.cm-completionDetail': { color: 'var(--ink-3)', fontStyle: 'normal', marginLeft: '14px', fontFamily: '-apple-system, BlinkMacSystemFont, sans-serif' },
    'li[aria-selected] .cm-completionDetail': { color: 'rgba(255,255,255,.8)' },
    '.cm-completionMatchedText': { textDecoration: 'none', fontWeight: '700' },
  },
  { dark: true },
)

function complete(c: CompletionContext, fields: string[] | null, whole = false) {
  const user = c.matchBefore(/request\.user\??\.[\w.]*/)
  if (user)
    return {
      from: user.from + user.text.indexOf('.', 'request.user'.length) + 1,
      options: userFields(fields).map((f) => ({ label: f.name, detail: f.about, type: 'property' })),
      validFor: /^[\w.]*$/,
    }
  const inside = c.matchBefore(/request\.\w*/)
  if (inside)
    return {
      from: inside.from + 'request.'.length,
      options: FIELDS.map((f) => ({ label: f.name, detail: f.about, type: 'property' })),
      validFor: /^\w*$/,
    }
  const word = c.matchBefore(/[A-Za-z]\w*/)
  if (!word || c.matchBefore(/\.\w*/)) return null
  return {
    from: word.from,
    options: [
      { label: 'request', detail: tr('la solicitud', 'the request'), type: 'variable' },
      ...(whole ? HOOK_TOOLS.map((f) => ({ label: f.name, detail: f.about, type: 'function' })) : TOOLS.map((f) => ({ label: f.name, apply: `${f.name}('')`, detail: f.about, type: 'function' }))),
      ...['const', 'if', 'else', 'return', 'for', 'of', 'true', 'false', 'null'].map((label) => ({ label, type: 'keyword' })),
    ],
    validFor: /^\w*$/,
  }
}

/** JavaScript con colores, autocompletar y el error en su línea. */
export default function Code(p: { fields: string[] | null; /** El del proyecto, no una regla */ whole?: boolean; value: string; onChange: (code: string) => void; fault: Fault | null; ref?: Ref<CodeApi> }) {
  const host = useRef<HTMLDivElement>(null)
  const view = useRef<EditorView>(null)
  const props = useRef(p)
  props.current = p

  useEffect(() => {
    if (!host.current) return
    // dentro de un shadow root pone sus estilos sin etiquetas <style>: la CSP del panel no las deja
    const root = host.current.shadowRoot ?? host.current.attachShadow({ mode: 'open' })
    const v = new EditorView({
      parent: root,
      root,
      state: EditorState.create({
        doc: props.current.value,
        extensions: [
          lineNumbers(),
          history(),
          drawSelection(),
          indentOnInput(),
          bracketMatching(),
          closeBrackets(),
          highlightActiveLine(),
          javascript(),
          syntaxHighlighting(colors),
          autocompletion({ override: [(c) => complete(c, props.current.fields, props.current.whole)], icons: false }),
          placeholder(props.current.whole ? 'export function onRequest(request) {\n}' : tr("if (request.country === 'RU') return block('No atendemos ahí')", "if (request.country === 'RU') return block('We do not operate there')")),
          keymap.of([...closeBracketsKeymap, ...completionKeymap, ...defaultKeymap, ...historyKeymap, indentWithTab]),
          EditorView.lineWrapping,
          EditorView.contentAttributes.of({ 'aria-label': props.current.whole ? tr('Código del proyecto', 'Project code') : tr('Código de la regla', 'Rule code') }),
          EditorView.updateListener.of((u) => u.docChanged && props.current.onChange(u.state.doc.toString())),
          theme,
        ],
      }),
    })
    view.current = v
    return () => v.destroy()
  }, [])

  // lo que cambia desde afuera: un ejemplo
  useEffect(() => {
    const v = view.current
    if (v && v.state.doc.toString() !== p.value) v.dispatch({ changes: { from: 0, to: v.state.doc.length, insert: p.value } })
  }, [p.value])

  useEffect(() => {
    const v = view.current
    if (!v) return
    const line = p.fault?.line ? v.state.doc.line(Math.min(p.fault.line, v.state.doc.lines)) : null
    v.dispatch(
      setDiagnostics(v.state, line && p.fault ? [{ from: line.from, to: line.to, severity: 'error', message: p.fault.message }] : []),
    )
  }, [p.fault])

  useImperativeHandle(p.ref, () => ({
    insert: (text) => {
      const v = view.current
      if (!v) return
      v.dispatch(v.state.replaceSelection(text))
      v.focus()
    },
  }))
  return <div ref={host} />
}
