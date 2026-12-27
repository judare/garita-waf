// Con la sesión abierta, directo al panel. Con `#` no: es un enlace a una parte de la presentación
if (localStorage.getItem('garita.token') && !location.hash) location.replace('app')
