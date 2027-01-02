# Diseño del panel

- **Menos texto.** Un título, el control y listo. Si algo se entiende sin explicarlo, no se explica.
- **Lo que haya que explicar va en la "i"** (`Hint`, en `ui/src/kit.tsx`), al lado del título: sale al pasar el mouse o al tocarla. Nada de párrafos ni listas de "Qué debes saber" en una hoja o una página.
- A la vista queda solo lo que alguien debe saber antes de decidir (algo que se comparte o que no tiene reversa), en una línea; el detalle, en su "i".
- Lo que se repite en cada fila se dice una sola vez, arriba. Lo que está bien no se anuncia: sale solo lo que pide atención.
- Una "i" lleva una o dos frases.
- **Una página empieza con un resumen y sigue con el detalle**, como Resumen: `Metrics` y una tarjeta al lado (`CARD`) arriba, la lista abajo.
- **Lo que ya está se dice con su palabra y su color** («Bloqueada»: `StateButton`); lo que se puede hacer va sin color (`IconButton`). Nunca el mismo dibujo para los dos.
- **Desbloquear y confiar en una IP siempre preguntan** (`askAllow`, en `ui/src/decide.tsx`), y de una IP muestran lo peor que intentó. Solo «Deshacer» un bloqueo recién puesto no pregunta.
- Los totales y la lista cuentan lo mismo. Lo que se deja por fuera se dice con su número.
- **De día, limpio**: página blanca y una sola superficie, gris `#f5f5f7` (`--card`), sin borde ni sombra; textos `#1d1d1f`, `#6e6e73` y `#86868b`; la acción principal en negro, una por vista, y el azul `#0071e3` en enlaces, foco y gráficas. Sin líneas entre filas: la del mouse se resalta con una banda gris redondeada, igual que la elegida; un estado es un punto de color y su texto en negro; el buscador va en una cápsula gris. Lo que solo cambia de día va con `day:`.
- **De día, fondos neutros**: el color va en un punto, una barra o un texto, nunca en el fondo de una fila, un aviso o una etiqueta (`soft`, en `ui/src/index.css`). Lo escogido va en negro. En el mapa, lo normal es azul vivo y los ataques, rojos: círculos de un solo color, sin borde, con resplandor como de noche; los que ya llegaron van translúcidos y los vuelos, fuertes; el servidor es blanco; el fondo es gris y lo que flota, blanco. De noche los fondos sí se tiñen.
