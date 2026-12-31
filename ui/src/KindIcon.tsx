import type { ReactNode } from 'react'

const ring = <circle cx="10" cy="10" r="7.3" />

/** Un dibujo por tipo de ataque (`KINDS`) y por lo que se revisa en Reglas, y los equipos, todos del mismo trazo. */
const ICONS: Record<string, ReactNode> = {
  nginx: <path d="M10 2.5 16.5 6.2v7.6L10 17.5l-6.5-3.7V6.2zM7.8 12.8V7.2l4.4 5.6V7.2" />,
  cloud: <path d="M6 15.5a3.5 3.5 0 0 1-.4-7 4.6 4.6 0 0 1 8.9 1 3 3 0 0 1-.5 6z" />,
  // reloj
  duration: (
    <>
      {ring}
      <path d="M10 5.8V10l2.800 1.900" />
    </>
  ),
  // un tarro de miel
  honeypot: <path d="M5 6.6h10M6 3.6h8v3H6zM5.6 6.6C4 8 3.4 9.600 3.400 11.300c0 3 2 5.200 4.600 5.200h4c2.600 0 4.600-2.200 4.600-5.200 0-1.700-.6-3.300-2.200-4.700M10 6.600v3.600a1.300 1.300 0 0 0 2.600 0" />,
  // lupa
  probe: (
    <>
      <circle cx="8.8" cy="8.8" r="5.6" />
      <path d="m13 13 4.2 4.2" />
    </>
  ),
  // base de datos
  sqli: (
    <>
      <ellipse cx="10" cy="4.9" rx="6.2" ry="2.4" />
      <path d="M3.8 4.9v10.2c0 1.3 2.8 2.4 6.2 2.4s6.2-1.1 6.2-2.4V4.9M3.8 10c0 1.3 2.8 2.4 6.2 2.4s6.2-1.1 6.2-2.4" />
    </>
  ),
  // terminal
  rce: (
    <>
      <rect x="2.5" y="3.8" width="15" height="12.4" rx="2.6" />
      <path d="m6 7.7 2.4 2.3L6 12.3M10.8 12.5h3.2" />
    </>
  ),
  // carpeta, hacia afuera
  traversal: (
    <path d="M2.5 6.3a2 2 0 0 1 2-2h2.9l2 2.1h6.1a2 2 0 0 1 2 2v5.4a2 2 0 0 1-2 2h-11a2 2 0 0 1-2-2zM10 13.6V9.5M8.1 11.2 10 9.3l1.9 1.9" />
  ),
  // llaves: { }
  operator: (
    <path d="M7.6 3.5C5.7 3.5 5 4.3 5 6v1.7C5 9.1 4.3 10 3 10c1.3 0 2 .9 2 2.3V14c0 1.7.7 2.5 2.6 2.5M12.4 3.5C14.3 3.5 15 4.3 15 6v1.7c0 1.4.7 2.3 2 2.3-1.3 0-2 .9-2 2.3V14c0 1.7-.7 2.5-2.6 2.5" />
  ),
  // hoja de árbol
  mongo: <path d="M10 2.4c3 2.6 4.3 5.1 4.3 7.7 0 2.7-1.6 4.7-4.3 5.9-2.7-1.2-4.3-3.2-4.3-5.9 0-2.6 1.3-5.1 4.3-7.7zM10 7v10.8" />,
  // red de nodos
  graphql: <path d="M10 3.2 15.9 6.6v6.8L10 16.8l-5.9-3.4V6.6zM10 3.2 4.1 13.4h11.8z" />,
  // capas
  redis: <path d="m10 3.4 7 3-7 3-7-3zM3 10l7 3 7-3M3 13.6l7 3 7-3" />,
  // lupa sobre renglones
  elastic: <path d="M3 5h14M3 10h5M3 15h4M12.6 8.8a3.1 3.1 0 1 1 0 6.2 3.1 3.1 0 0 1 0-6.2zM14.9 14.2l2.3 2.3" />,
  // red: dos entradas, un medio y dos salidas
  behavior: (
    <>
      <path d="M5.6 5.6 8.5 8.6M5.6 14.4l2.9-3M11.5 8.6l2.9-3M11.5 11.4l2.9 3" />
      <circle cx="4.2" cy="4.6" r="1.7" />
      <circle cx="4.2" cy="15.4" r="1.7" />
      <circle cx="10" cy="10" r="2.1" />
      <circle cx="15.8" cy="4.6" r="1.7" />
      <circle cx="15.8" cy="15.4" r="1.7" />
    </>
  ),
  // aviso
  errors: <path d="M10 3.2 17.4 16H2.6zM10 8.2v3.6M10 13.9v.01" />,
  // etiqueta: </>
  xss: <path d="m6.2 6.2-3.7 3.8 3.7 3.8M13.8 6.2l3.7 3.8-3.7 3.8M11.4 4.3 8.6 15.7" />,
  // mira
  tool: (
    <>
      <circle cx="10" cy="10" r="5.4" />
      <path d="M10 2.3v4M10 13.7v4M2.3 10h4M13.7 10h4" />
    </>
  ),
  // renglones, y uno más
  fields: <path d="M3 5h14M3 10h7M3 15h7M14.5 10v5.6M11.7 12.8h5.6" />,
  // hoja con aviso
  file: <path d="M11.6 2.7H6.4a2 2 0 0 0-2 2v10.6a2 2 0 0 0 2 2h7.2a2 2 0 0 0 2-2V6.7zM11.6 2.7v4h4M10 9.4v2.8M10 14.6v.01" />,
  // capas de cebolla
  tor: (
    <>
      {ring}
      <circle cx="10" cy="10" r="4.2" />
      <path d="M10 10v.01" />
    </>
  ),
  // candado
  vpn: (
    <>
      <rect x="3.9" y="8.8" width="12.2" height="8.4" rx="2.3" />
      <path d="M6.7 8.8V6.2a3.3 3.3 0 0 1 6.6 0v2.6" />
    </>
  ),
  // rayo
  flood: <path d="M11.2 2.5 4.3 11.4h5l-.7 6.1 7.1-8.9h-5.1z" />,
  // numeral
  encoded: <path d="M7.9 3.2 6.3 16.8M13.7 3.2l-1.6 13.6M3.4 7.4h13.8M2.8 12.6h13.8" />,
  // regla
  size: <path d="M2.6 6.6h14.8v6.8H2.6zM6 6.6v2.8M9 6.6v3.8M12 6.6v2.8M15 6.6v2.8" />,
  // a ver qué hay
  scan: (
    <>
      {ring}
      <path d="M7.9 8.1a2.15 2.15 0 1 1 3.2 1.9c-.7.4-1.1.8-1.1 1.6M10 13.9v.01" />
    </>
  ),
  // globo
  country: (
    <>
      {ring}
      <ellipse cx="10" cy="10" rx="3.1" ry="7.3" />
      <path d="M2.7 10h14.6" />
    </>
  ),
  // servidores
  network: (
    <>
      <rect x="2.9" y="3.3" width="14.2" height="5.7" rx="1.8" />
      <rect x="2.9" y="11" width="14.2" height="5.7" rx="1.8" />
      <path d="M6 6.15v.01M6 13.85v.01" />
    </>
  ),
  // medidor
  reputation: <path d="M3.2 14.6a7.4 7.4 0 1 1 13.6 0M10 11.4l3.3-3.9M10 11.4v.01" />,
  // lápiz
  custom: <path d="m12.6 4.2 3.2 3.2-8.7 8.7-4 .8.8-4zM10.6 6.2l3.2 3.2" />,
  // persona
  identity: (
    <>
      <circle cx="10" cy="6.5" r="3.4" />
      <path d="M3.7 17.2c.5-3.2 2.9-5 6.3-5s5.8 1.8 6.3 5" />
    </>
  ),
  // robot
  bot: (
    <>
      <rect x="3.3" y="6.8" width="13.4" height="9.7" rx="2.8" />
      <path d="M10 6.8V3.3M7.4 11v1.2M12.6 11v1.2" />
    </>
  ),
  // enlace
  url: <path d="M8.4 11.6a3.4 3.4 0 0 0 4.8 0l2.9-2.9a3.4 3.4 0 0 0-4.8-4.8l-1 1M11.6 8.4a3.4 3.4 0 0 0-4.8 0l-2.9 2.9a3.4 3.4 0 0 0 4.8 4.8l1-1" />,
  // hoja
  body: <path d="M11.6 2.7H6.4a2 2 0 0 0-2 2v10.6a2 2 0 0 0 2 2h7.2a2 2 0 0 0 2-2V6.7zM11.6 2.7v4h4M7.5 10.4h5M7.5 13.4h3.2" />,
  phone: <path d="M7.4 2.5h5.2a2 2 0 0 1 2 2v11a2 2 0 0 1-2 2H7.4a2 2 0 0 1-2-2v-11a2 2 0 0 1 2-2zM9.2 14.9h1.6" />,
  tablet: <path d="M5.3 2.5h9.4a2 2 0 0 1 2 2v11a2 2 0 0 1-2 2H5.3a2 2 0 0 1-2-2v-11a2 2 0 0 1 2-2zM9 14.9h2" />,
  computer: <path d="M5.2 4h9.6a1.7 1.7 0 0 1 1.7 1.7v7.1h-13V5.7A1.7 1.7 0 0 1 5.2 4zM1.9 15.9h16.2" />,
  // prohibido
  manual: (
    <>
      {ring}
      <path d="m4.9 4.9 10.2 10.2" />
    </>
  ),
}

/** Solo los trazos, para dibujarlo dentro de otro SVG. Lo que no tiene uno propio: un escudo. */
export const KindShape = ({ kind }: { kind: string }) => ICONS[kind] ?? <path d="M10 2.5 16.2 5v4.8c0 3.7-2.5 6.3-6.2 7.7-3.7-1.4-6.2-4-6.2-7.7V5z" />

export const KindIcon = ({ kind, className = 'h-[17px] w-[17px] text-ink-3' }: { kind: string; className?: string }) => (
  <svg viewBox="0 0 20 20" aria-hidden className={`shrink-0 fill-none stroke-current stroke-[1.5] ${className}`} strokeLinecap="round" strokeLinejoin="round">
    <KindShape kind={kind} />
  </svg>
)
