// Antes de pintar, para que quien usa el modo claro no vea un destello negro
document.documentElement.dataset.theme = localStorage.getItem('waf.theme') === 'light' ? 'light' : 'dark'
document.documentElement.lang = localStorage.getItem('waf.lang') ?? (/^es\b/i.test(navigator.language) ? 'es' : 'en')
