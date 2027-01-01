# Diseño del panel

- **Menos texto.** Un título, el control y listo. Si algo se entiende sin explicarlo, no se explica.
- **Lo que haya que explicar va en la "i"** (`Hint`, en `ui/src/kit.tsx`), al lado del título: sale al pasar el mouse o al tocarla. Nada de párrafos ni listas de "Qué debes saber" en una hoja o una página.
- A la vista queda solo lo que alguien debe saber antes de decidir (algo que se comparte o que no tiene reversa), en una línea; el detalle, en su "i".
- Lo que se repite en cada fila se dice una sola vez, arriba. Lo que está bien no se anuncia: sale solo lo que pide atención.
- Una "i" lleva una o dos frases.
- **Una página empieza con un resumen y sigue con el detalle**, como Resumen: `Metrics` y una tarjeta al lado (`CARD`) arriba, la lista abajo.
- Los totales y la lista cuentan lo mismo. Lo que se deja por fuera se dice con su número.
- **De día, fondos neutros**: el color va en un punto, una barra o un texto, nunca en el fondo de una fila, un aviso o una etiqueta (`soft`, en `ui/src/index.css`). Lo escogido va en negro. En el mapa, lo normal es azul vivo y los ataques, rojos: círculos de un solo color, sin borde, con resplandor como de noche; el servidor es blanco; el mar y la tierra van suaves (`SOFT`, en `ui/src/mapStyle.ts`) para que resalte el tráfico; el fondo es gris y lo que flota, blanco. De noche los fondos sí se tiñen.
