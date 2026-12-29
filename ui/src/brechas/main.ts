import '../landing/landing.css'
import './brechas.css'
import './colombia.webp'
import { banks } from './banks'
import { incidents } from './cases'
import { one } from './dom'
import { phish } from './phish'

if (localStorage.getItem('garita.token')) one('.in').textContent = 'Ir al panel'
if (document.querySelector('.claims')) banks()
else if (document.querySelector('.lures')) phish()
else incidents()

// Lo que se explica al pasar el mouse o tocar: en la capa de encima, para que nada lo corte
const tip = document.createElement('div')
tip.className = 'tip-box'
tip.popover = 'manual'
document.body.append(tip)
const hide = () => tip.matches(':popover-open') && tip.hidePopover()
document.addEventListener('pointerover', (e) => {
  const d = (e.target as Element).closest<HTMLElement>('[data-tip]')
  if (!d) return hide()
  tip.textContent = d.dataset.tip!
  tip.showPopover()
  const r = (d.querySelector('.bar-in') ?? d).getBoundingClientRect()
  if ('side' in d.dataset) {
    const right = r.right + 6 + tip.offsetWidth < innerWidth - 12
    tip.style.left = `${Math.max(12, right ? r.right + 6 : r.left - tip.offsetWidth - 6)}px`
    tip.style.top = `${r.top + 14}px`
    return
  }
  tip.style.left = `${Math.max(12, Math.min(r.left + r.width / 2 - tip.offsetWidth / 2, innerWidth - tip.offsetWidth - 12))}px`
  tip.style.top = `${r.top - tip.offsetHeight - 6}px`
})
addEventListener('scroll', hide, true)
