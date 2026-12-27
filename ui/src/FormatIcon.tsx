import type { ReactNode } from 'react'
import { tr } from './lang'

/** Lo que contesta una ruta (`format_of` en `src/stats.rs`): su nombre y su dibujo. */
const FORMATS: Record<string, readonly [string, ReactNode]> = {
  // una ventana
  html: [tr('Página', 'Page'), <path d="M2 4.7A1.7 1.7 0 0 1 3.7 3h8.6A1.7 1.7 0 0 1 14 4.7v6.6a1.7 1.7 0 0 1-1.7 1.7H3.7A1.7 1.7 0 0 1 2 11.3zM2 6.3h12M4.2 4.66h.01M6 4.66h.01" />],
  json: ['JSON', <path d="M6.2 2.7c-1.5 0-2.1.6-2.1 2v1.4c0 1.1-.5 1.9-1.6 1.9 1.1 0 1.6.8 1.6 1.9v1.4c0 1.4.6 2 2.1 2M9.8 2.7c1.5 0 2.1.6 2.1 2v1.4c0 1.1.5 1.9 1.6 1.9-1.1 0-1.6.8-1.6 1.9v1.4c0 1.4-.6 2-2.1 2" />],
  xml: ['XML', <path d="M5 4.3 1.7 8 5 11.7M11 4.3 14.3 8 11 11.7M9.2 3.2 6.8 12.8" />],
  css: ['CSS', <path d="M6.4 2.8 4.9 13.2M11.1 2.8 9.6 13.2M2.8 6.1h11M2.2 9.9h11" />],
  js: ['JavaScript', <path d="M3.7 2.3h8.6a1.4 1.4 0 0 1 1.4 1.4v8.6a1.4 1.4 0 0 1-1.4 1.4H3.7a1.4 1.4 0 0 1-1.4-1.4V3.7a1.4 1.4 0 0 1 1.4-1.4zM7 7v3.3c0 .8-.4 1.2-1.1 1.2-.5 0-.9-.2-1.1-.6M11.3 7.6c-.3-.4-.7-.6-1.2-.6-.7 0-1.2.4-1.2 1 0 1.5 2.5.8 2.5 2.3 0 .7-.6 1.2-1.3 1.2-.6 0-1.1-.3-1.3-.7" />],
  image: [tr('Imagen', 'Image'), <path d="M3.7 2.8h8.6A1.7 1.7 0 0 1 14 4.5v7a1.7 1.7 0 0 1-1.7 1.7H3.7A1.7 1.7 0 0 1 2 11.5v-7a1.7 1.7 0 0 1 1.7-1.7zM2.3 11.6l3.3-3.3 2.4 2.4 2-1.9 3.6 3.3M10.7 5.4a.9.9 0 1 1 0 1.8.9.9 0 0 1 0-1.8z" />],
  font: [tr('Fuente', 'Font'), <path d="M2.5 12.9 7.2 3h1.6l4.7 9.9M4.4 9.3h7.2" />],
  media: [tr('Audio o video', 'Audio or video'), <path d="M8 1.9a6.1 6.1 0 1 1 0 12.2A6.1 6.1 0 0 1 8 1.9zM6.7 5.7v4.6L10.4 8z" />],
  text: [tr('Texto', 'Text'), <path d="M2.5 4h11M2.5 8h11M2.5 12h6.5" />],
  stream: [tr('En vivo', 'Live stream'), <path d="M1.8 8h2.5l1.9-4.6 3.4 9.2L11.7 8h2.5" />],
  file: [tr('Archivo', 'File'), <path d="M8.9 1.9H5A1.5 1.5 0 0 0 3.5 3.4v9.2A1.5 1.5 0 0 0 5 14.1h6a1.5 1.5 0 0 0 1.5-1.5V5.5zM8.9 1.9v3.6h3.6" />],
}

export const formatName = (kind?: string | null) => (kind ? FORMATS[kind]?.[0] : undefined)

/** El dibujo de un tipo de respuesta, del tamaño de una carpeta. */
export const FormatIcon = ({ kind, className }: { kind: string; className: string }) => (
  <svg viewBox="0 0 16 16" aria-hidden className={`h-4 w-4 shrink-0 fill-none stroke-[1.35] ${className}`} strokeLinecap="round" strokeLinejoin="round">
    {FORMATS[kind]?.[1]}
  </svg>
)
