import '../landing/landing.css'
import '../scene.css'
import './cve.css'

// la página llega hecha (`src/cloud/pages.rs`): aquí solo se busca en la lista
const EN = document.documentElement.lang === 'en'
if (localStorage.getItem('garita.token')) document.querySelectorAll('.in').forEach((e) => (e.textContent = EN ? 'Open the panel' : 'Ir al panel'))

const find = document.querySelector<HTMLInputElement>('#find')
if (find) {
  const plain = (s: string) => s.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase()
  const parts = [...document.querySelectorAll<HTMLElement>('main section[id]')].map((section) => ({ section, rows: [...section.querySelectorAll('li')].map((li) => ({ li, text: plain(`${li.textContent} ${li.dataset.name}`) })) }))
  const none = document.querySelector<HTMLElement>('#none')!
  find.addEventListener('input', () => {
    const words = plain(find.value).split(/\s+/).filter(Boolean)
    let any = false
    for (const { section, rows } of parts) {
      let some = false
      for (const { li, text } of rows) some = !(li.hidden = !words.every((w) => text.includes(w))) || some
      section.hidden = !some
      any ||= some
    }
    none.hidden = any
  })
}
