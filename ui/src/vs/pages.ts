// Las páginas que comparan a Garita con otro WAF: `/vs/aws-waf` y `/en/vs/aws-waf`. Aquí está lo que dicen; el dibujo, en
// `main.ts`. Las arma `vite.config.ts`, así que esto no puede usar nada del navegador.
// Las cifras de los demás son las publicadas por open-appsec (diciembre de 2025) y las de Garita, las de `docs/medicion.md`:
// si cambian, cambian aquí también. Lo que se dice de cada uno sale de su documentación oficial.

export type Lang = 'es' | 'en'
type Text = readonly [es: string, en: string]
type Rival = {
  id: string
  name: string
  /** Ataques que detuvo y uso real que frenó, en % */
  stops: number
  hurts: number
  /** Con qué se midió */
  setup: Text
  where: Text
  cost: Text
  /** Lo demás que cambia: qué, Garita, el otro */
  more: readonly (readonly [Text, Text, Text])[]
  /** Cuándo es mejor el otro */
  pick: readonly Text[]
}

export const GARITA = { stops: 97.96, hurts: 0.087, plain: 48.98 }

const CLOSED: Text = ['Cerrado', 'Closed']
const OPEN: Text = ['Abierto, licencia MIT', 'Open, MIT license']
const CODE: Text = ['Su código', 'Its code']
const BODY: Text = ['Cuánto lee de lo que mandan', 'How much of a body it reads']
const MEGA: Text = ['El primer MB', 'The first MB']
const FLOOD: Text = ['Te preocupa un DDoS grande: hay que frenarlo antes de que llegue a tu servidor.', 'You worry about a large DDoS: it has to be stopped before it reaches your server.']

export const RIVALS: readonly Rival[] = [
  {
    id: 'aws-waf',
    name: 'AWS WAF',
    stops: 79.891,
    hurts: 6.046,
    setup: ['con las reglas administradas de AWS', 'with the AWS managed rules'],
    where: ['En AWS: CloudFront, un balanceador o API Gateway', 'On AWS: CloudFront, a load balancer or API Gateway'],
    cost: ['Por uso: cada mes y cada millón de solicitudes', 'By use: every month and every million requests'],
    more: [
      [BODY, MEGA, ['De 8 a 64 KB, según dónde esté', '8 to 64 KB, depending on where it sits']],
      [CODE, OPEN, CLOSED],
    ],
    pick: [
      ['Todo lo tuyo vive en AWS y no tienes servidores que administrar.', 'Everything you run lives on AWS and you have no servers to manage.'],
      FLOOD,
    ],
  },
  {
    id: 'cloudflare',
    name: 'Cloudflare',
    stops: 63.462,
    hurts: 0.06,
    setup: ['con sus reglas administradas y las de OWASP', 'with its managed rules and the OWASP ones'],
    where: ['En la red de Cloudflare, antes de tu servidor', "On Cloudflare's network, in front of your server"],
    cost: ['Reglas completas desde el plan Pro, 20 USD al mes', 'Full rules from the Pro plan, 20 USD a month'],
    more: [
      [BODY, MEGA, ['Hasta 128 KB en Enterprise', 'Up to 128 KB on Enterprise']],
      [CODE, OPEN, CLOSED],
    ],
    pick: [
      ['También quieres una CDN que acerque tu sitio a cada país.', 'You also want a CDN that brings your site closer to every country.'],
      FLOOD,
      ['O los dos: Cloudflare adelante y Garita en tu servidor.', 'Or both: Cloudflare in front and Garita on your server.'],
    ],
  },
  {
    id: 'azure-waf',
    name: 'Azure WAF',
    stops: 97.537,
    hurts: 54.412,
    setup: ['con OWASP CRS 3.2', 'with OWASP CRS 3.2'],
    where: ['En Azure: Front Door o Application Gateway', 'On Azure: Front Door or Application Gateway'],
    cost: ['Va con la puerta de enlace, que se paga', 'Comes with the gateway, which is paid'],
    more: [[CODE, OPEN, CLOSED]],
    pick: [
      ['Todo lo tuyo vive en Azure y tienes tiempo de ajustar sus reglas a tu app.', 'Everything you run lives on Azure and you have time to tune its rules to your app.'],
      FLOOD,
    ],
  },
  {
    id: 'google-cloud-armor',
    name: 'Cloud Armor',
    stops: 91.006,
    hurts: 56.999,
    setup: ['con sus reglas preconfiguradas, sensibilidad 2', 'with its preconfigured rules, sensitivity 2'],
    where: ['En Google Cloud, en el balanceador', 'On Google Cloud, at the load balancer'],
    cost: ['Por política, por regla y por millón de solicitudes', 'Per policy, per rule and per million requests'],
    more: [[CODE, OPEN, CLOSED]],
    pick: [
      ['Todo lo tuyo vive en Google Cloud y tienes tiempo de ajustar sus reglas a tu app.', 'Everything you run lives on Google Cloud and you have time to tune its rules to your app.'],
      FLOOD,
    ],
  },
  {
    id: 'modsecurity',
    name: 'ModSecurity',
    stops: 92.257,
    hurts: 18.638,
    setup: ['en NGINX, con OWASP CRS 4.20', 'on NGINX, with OWASP CRS 4.20'],
    where: ['En tu servidor, como módulo de nginx o Apache', 'On your server, as an nginx or Apache module'],
    cost: ['Gratis', 'Free'],
    more: [
      [CODE, OPEN, ['Abierto, licencia Apache 2.0', 'Open, Apache 2.0 license']],
      [['Ver qué pasa', 'Seeing what happens'], ['Con su panel', 'In its panel'], ['En archivos de registro', 'In log files']],
    ],
    pick: [
      ['Quieres un estándar con reglas muy conocidas, y tienes quién las afine.', 'You want a standard with well-known rules, and someone to tune them.'],
      ['Usas Apache o un sistema donde Garita no corre: necesita Linux y nginx.', 'You run Apache or a system Garita does not support: it needs Linux and nginx.'],
    ],
  },
  {
    id: 'f5-waf-nginx',
    name: 'F5 WAF for NGINX',
    stops: 91.009,
    hurts: 2.868,
    setup: ['antes NGINX App Protect, con su perfil por defecto', 'formerly NGINX App Protect, with its default profile'],
    where: ['En tu servidor o en Kubernetes, con NGINX Plus', 'On your server or Kubernetes, with NGINX Plus'],
    cost: ['Suscripción', 'Subscription'],
    more: [[CODE, OPEN, CLOSED]],
    pick: [
      ['Ya pagas NGINX Plus y quieres el soporte de F5.', 'You already pay for NGINX Plus and want support from F5.'],
      ['Tu app corre en Kubernetes con el Ingress de NGINX.', 'Your app runs on Kubernetes with the NGINX Ingress.'],
    ],
  },
]

export const pathOf = (id: string, lang: Lang) => (lang === 'en' ? `./en/vs/${id}` : `./vs/${id}`)

/** Los enlaces del pie, en todas las páginas de presentación. */
export const links = (lang: Lang, now?: string) =>
  RIVALS.map((r) => `<a href="${pathOf(r.id, lang)}"${r.id === now ? ' aria-current="page"' : ''}>Garita vs ${r.name}</a>`).join('')

const LOGO = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M2.5 21.5v-10a9.5 9.5 0 0 1 8.2-9.42V21.5z"/><path d="M13.3 14.1h8.2v7.4h-8.2z"/><path d="M13.3 2.08a9.5 9.5 0 0 1 8.2 9.42h-8.2z"/></svg>'
const REPO = 'https://github.com/judare/garita-waf'
/** De mil, cuántos. */
const of1000 = (share: number) => Math.round(share * 10)

/** La página de uno: lo que va en `<!--head-->`, `<!--body-->` y `<!--foot-->` de `vs.html`. */
export function build(shell: string, id: string, lang: Lang) {
  const r = RIVALS.find((r) => r.id === id)!
  const at = lang === 'en' ? 1 : 0
  const tr = (es: string, en: string) => (at ? en : es)
  const n = (x: number, digits = 0) => x.toLocaleString(at ? 'en-US' : 'es-CO', { minimumFractionDigits: digits, maximumFractionDigits: digits })
  const pct = (x: number, digits = 1) => n(x, digits) + (at ? '%' : ' %')
  const home = at ? './en' : './'
  const site = 'https://garita.run'
  const title = `Garita vs ${r.name}`
  const [passG, passR, hurtG, hurtR] = [of1000(100 - GARITA.stops), of1000(100 - r.stops), of1000(GARITA.hurts), of1000(r.hurts)]
  const about = tr(
    `De mil ataques, a Garita se le pasan ${passG} y a ${r.name}, ${passR}. De mil clientes, Garita frena por error a ${hurtG} y ${r.name}, a ${hurtR}.`,
    `Out of a thousand attacks, ${passG} get past Garita and ${passR} past ${r.name}. Out of a thousand customers, Garita stops ${hurtG} by mistake and ${r.name}, ${hurtR}.`,
  )
  const head = `<title>${title}</title>
    <meta name="description" content="${about}" />
    <link rel="canonical" href="${site}${pathOf(id, lang).slice(1)}" />
    <link rel="alternate" hreflang="es" href="${site}/vs/${id}" />
    <link rel="alternate" hreflang="en" href="${site}/en/vs/${id}" />
    <meta property="og:type" content="website" />
    <meta property="og:url" content="${site}${pathOf(id, lang).slice(1)}" />
    <meta property="og:title" content="${title}" />
    <meta property="og:description" content="${about}" />
    <meta property="og:image" content="${site}/og-${lang}.jpg" />
    <meta name="twitter:card" content="summary_large_image" />`
  const card = (name: string, bad: number, says: string, mine: boolean) =>
    `<div class="field${mine ? ' mine' : ''}" data-bad="${bad}"><p class="name">${mine ? LOGO : ''}${name}</p><p class="big"><b data-to="${bad}">${n(bad)}</b><span>${says}</span></p><canvas aria-hidden="true"></canvas></div>`
  const row = (what: string, mine: string, other: string) => `<tr><th scope="row">${what}</th><td>${mine}</td><td>${other}</td></tr>`
  const near = Math.abs(hurtG - hurtR) < 2
  const body = `<header><a class="logo" href="${home}#inicio">${LOGO}Garita</a><nav><a href="#ataques">${tr('Ataques', 'Attacks')}</a><a href="#clientes">${tr('Clientes', 'Customers')}</a><a href="#diferencias">${tr('Diferencias', 'Differences')}</a><a href="#prueba">${tr('La prueba', 'The test')}</a></nav><a class="in" href="./app">${tr('Entrar', 'Sign in')}</a><a class="pill" href="./app?crear">${tr('Crear cuenta', 'Create account')}</a></header>
<main data-lang="${lang}">
<section class="hero duel" data-name="${r.name}" data-garita="${GARITA.stops},${GARITA.hurts}" data-rival="${r.stops},${r.hurts}">
<canvas aria-hidden="true"></canvas>
<div class="w"><h1>Garita<br><span class="vs">vs</span> ${r.name}.</h1><p class="sub">${tr('Los mismos ataques, al mismo tiempo. Mira cuáles entran.', 'The same attacks, at the same time. Watch which ones get in.')}</p><div class="go"><a class="pill" href="./app?crear">${tr('Crear cuenta', 'Create account')}</a><a href="#prueba">${tr('Cómo se midió →', 'How it was measured →')}</a></div></div>
<p class="legend"><i class="no"></i>${tr('Ataque', 'Attack')}<i class="ok"></i>${tr('Cliente', 'Customer')}<span>${tr('Animación con lo medido', 'Animated from the results')}</span></p>
</section>
<div class="over">
<section class="w" id="ataques"><h2>${tr('Mil ataques.', 'A thousand attacks.')}</h2><p class="lead">${tr('Cada luz roja llegó a la app.', 'Every red light reached the app.')}</p>
<div class="fields">${card('Garita', passG, tr('entraron', 'got in'), true)}${card(r.name, passR, tr('entraron', 'got in'), false)}</div>
<p class="fine">${tr(`Garita, con “Ataques en los datos enviados” en Rechazar. De fábrica solo los registra, para que primero veas tu tráfico: así entran ${of1000(100 - GARITA.plain)}.`, `Garita with “Attacks in the data sent” set to Reject. Out of the box it only logs them, so you see your traffic first: that way ${of1000(100 - GARITA.plain)} get in.`)}</p></section>
<section class="w" id="clientes"><h2>${tr('Mil clientes.', 'A thousand customers.')}</h2><p class="lead">${near ? tr('Casi nadie se queda afuera por error. Aquí empatan.', 'Almost nobody is left out by mistake. Here it is a tie.') : tr('Cada luz roja es alguien que se quedó afuera por error.', 'Every red light is someone left out by mistake.')}</p>
<div class="fields">${card('Garita', hurtG, tr('afuera por error', 'left out by mistake'), true)}${card(r.name, hurtR, tr('afuera por error', 'left out by mistake'), false)}</div></section>
<section class="w" id="diferencias"><h2>${tr('Lo que cambia.', 'What changes.')}</h2>
<div class="table"><table><thead><tr><td></td><th scope="col">${LOGO}Garita</th><th scope="col">${r.name}</th></tr></thead><tbody>
${row(tr('Dónde vive', 'Where it lives'), tr('En tu servidor, junto a nginx', 'On your server, next to nginx'), r.where[at]!)}
${row(tr('Cuánto cuesta', 'What it costs'), tr('Gratis', 'Free'), r.cost[at]!)}
${r.more.map((m) => row(m[0][at]!, m[1][at]!, m[2][at]!)).join('\n')}
</tbody></table></div>
<div class="picks"><div><h3>${tr(`Escoge ${r.name} si`, `Choose ${r.name} if`)}</h3><ul>${r.pick.map((p) => `<li>${p[at]}</li>`).join('')}</ul></div>
<div><h3>${tr('Escoge Garita si', 'Choose Garita if')}</h3><ul><li>${tr('Tienes tu propio servidor Linux con nginx.', 'You have your own Linux server with nginx.')}</li><li>${tr('Quieres ver quién llega, qué intenta y por qué no entró.', 'You want to see who comes, what they try and why they did not get in.')}</li><li>${tr('Prefieres que tu tráfico no pase por la red de nadie más.', "You would rather not send your traffic through anyone else's network.")}</li></ul></div></div></section>
<section class="w" id="prueba"><h2>${tr('La prueba.', 'The test.')}</h2><div class="proof">
<div><b>${n(73924)}</b><p>${tr('ataques y', 'attacks and')} ${n(1040242)} ${tr('solicitudes reales de 692 sitios, del', 'real requests from 692 sites, from the')} <a href="https://github.com/openappsec/waf-comparison-project">WAF Comparison Project</a>.</p></div>
<div><b>${pct(GARITA.stops)}</b><p>${tr(`de los ataques detuvo Garita, y frenó ${pct(GARITA.hurts, 2)} del uso real. Lo medimos nosotros en diciembre de 2026.`, `of the attacks stopped by Garita, and ${pct(GARITA.hurts, 2)} of real use. We measured it in December 2026.`)}</p></div>
<div><b>${pct(r.stops)}</b><p>${tr(`detuvo ${r.name}, y frenó ${pct(r.hurts, 2)}, ${r.setup[0]}. Lo`, `stopped by ${r.name}, and ${pct(r.hurts, 2)} of real use, ${r.setup[1]}.`)} <a href="https://www.openappsec.io/post/best-waf-solutions-in-2026-real-world-comparison">${tr('publicó open-appsec', 'Published by open-appsec')}</a>${tr(', que hace otro WAF.', ', who make another WAF.')}</p></div></div>
<p class="fine">${tr(`No son dos pruebas idénticas: la de ellos tiene 360 ataques más. Mejoramos nuestras reglas mirando estas muestras; en GoTestWAF, que es más independiente, Garita detiene 65,9 %. Con otros ajustes, ${r.name} da otras cifras.`, `These are not two identical tests: theirs has 360 more attacks. We improved our rules by looking at these samples; on GoTestWAF, which is more independent, Garita stops 65.9%. With other settings, ${r.name} gives other figures.`)} <a href="${REPO}/blob/main/docs/${at ? 'measurement' : 'medicion'}.md">${tr('Todo, y cómo repetirlo →', 'All of it, and how to run it again →')}</a></p></section>
</div>
<section class="end w" id="instalar"><h2>${tr('Pon tu garita.', 'Put up your garita.')}</h2><p class="lead">${tr('Crea tu cuenta, copia la línea con tu llave y pégala en tu servidor.', 'Create your account, copy the line with your key and paste it on your server.')}</p><div class="go"><a class="pill" href="./app?crear">${tr('Crear cuenta', 'Create account')}</a><a href="${REPO}">${tr('Ver el código →', 'See the code →')}</a></div></section>
<footer class="w"><nav class="versus" aria-label="${tr('Comparaciones', 'Comparisons')}">${links(lang, id)}</nav><div><a href="${home}#inicio">${tr('Inicio', 'Home')}</a><a href="${pathOf(id, at ? 'es' : 'en')}" hreflang="${at ? 'es' : 'en'}" lang="${at ? 'es' : 'en'}">${at ? 'Español' : 'English'}</a><a href="${REPO}">GitHub</a><span>MIT</span></div><p>${tr(`${r.name} es marca de su dueño. Garita no tiene relación con él.`, `${r.name} is a trademark of its owner. Garita is not affiliated with it.`)}</p></footer></main>`
  return shell.replace('lang="es"', `lang="${lang}"`).replace('<title>Garita</title>', () => head).replace('<!--body-->', () => body)
}
