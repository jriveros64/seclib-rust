# AGENTS.md

<!-- metodo-comun:inicio (plantilla de A_Desarrollo_SAAS, bitacora_aprendizaje/plantillas/BLOQUE_METODO_CAPA3.md; no editar aqui: se reemplaza entero) -->
## Método de trabajo: uno solo para todos los proyectos

Por decisión del dueño (2026-10-16): «Un sola manera de trabajar».
- **Raíz del método (`<metodo>`):** en el laptop, `C:\Users\DELL\A_Desarrollo_SAAS`; en el servidor, `~/metodo/A_Desarrollo_SAAS`. Las rutas de este bloque son relativas a esa raíz.
- **Norma:** `<metodo>/bitacora_aprendizaje/lecciones/ESTANDAR_METODO.md`, por secciones.
- **Lo vigente:** `<metodo>/bitacora_aprendizaje/avisos/2026-10-16_como_se_trabaja_termino_a_priori_y_cuatro_criterios.md`, que se lee primero.

Resumen, sin reemplazar esas fuentes:
- **El producto es real y 100 % funcional, no un MVP.** Cada tramo nace con su término a priori: piezas, total, cómo se acepta cada una y quién mide. Mientras sigan vigentes el contrato y la autorización de la pieza, el bucle de auditoría es técnico y no vuelve al dueño en cada ronda. Sin progreso verificable no se repite el mismo despacho: se cambia el instrumento o se escala. Va al dueño cuando continuar exige cambiar el contrato o la autorización (§2, punto 7).
- **El avance es ACEPTADAS / total**, nunca un porcentaje. CERRADO lo declara sólo el dueño.
- **Al cerrar cada tramo se miden las 4 E.** Lo no medido se escribe NO MEDIDO.
  - **eficaz:** cumple el objetivo definido;
  - **eficiente:** el camino más corto;
  - **económico:** el costo real de Codex, sacado del rollout;
  - **aséptico:** limpio y sin parches. Un parche se informa como parche.
- **Primero el usuario del cliente, y flexible, no camisa de fuerza (§2, punto 4, v1.33):** entre alternativas que
  cumplen por igual la ley, la seguridad y los invariantes, se elige la más útil y fácil para el usuario del cliente.
  Lo que varía legítimamente entre clientes se ofrece como opción por cliente, con un valor inicial seguro y visible
  para el rol autorizado; una variación plausible sin confirmar se le plantea al dueño con recomendación, no se elige
  en silencio. No se parametriza lo que no varía.
- **Antes de cada despacho a Codex** se comprueba el `config.toml` en uso: `gpt-5.6-sol` / `medium`, sin `service_tier`. Se agrupan comandos y no se acota la revisión.
- **Aceptación de suite y lint (§3, v1.32):** este proyecto nombra en su capa 3, fuera de este bloque, en una línea
  «Aceptación de suite y lint», su suite completa, su lint y su piso de cobertura (un valor o «ninguno»); dentro del
  bloque no se rellena, porque se reemplaza entero. Un criterio que sólo pide suite y lint en verde
  queda ACEPTADO con las dos APROBADAS y el APTO de Codex, que no es el autor, todo sobre la misma revisión. Un
  INESTABLE no se salva repitiendo. Sin esta línea completa, el criterio sigue sin aceptar.
- **Fuentes externas (§2.3):** una premisa externa que sostiene una decisión la busca Codex, por el puente en modo consulta, con `<metodo>/bitacora_aprendizaje/plantillas/CONSULTA_WEB.md`. La ratifica Claude, que lee él mismo la fuente decisiva y deja la línea `ratificación web:` en el registro. Antes de escribir «no se pudo leer» se prueba otra vía (dueño, 2026-11-27 17:59 y 18:00).
- **Clase de autorización con fuente directa** (dueño, 2026-11-27 18:40, extiende a todos `DEC-378` de A_Remuneraciones): una decisión técnica que ya es del proyecto, con fuente primaria directa buscada y ratificada por §2.3, se registra con su fuente y no se consulta al dueño. Quedan siempre fuera las dependencias (§6), el marco legal que aplica al producto (§3.11, familia 9), la norma (§7) y las reglas de seguridad.
- **Empujar está autorizado de forma permanente** (dueño, 2026-11-27 20:59 y 21:07, «si agregalo para todos»): una sesión empuja sus ramas de trabajo y sus registros sin preguntarle al dueño, aunque la regla general de Claude Code diga empujar sólo cuando el usuario lo pide. Esta línea es ese pedido. La unión a `main` sigue yendo por la puerta. El push forzado, los remotos que no son del dueño y las dudas técnicas no entran: las dudas se consultan al custodio, y la sesión avanza con la opción reversible.
- **Este `AGENTS.md` lleva sólo mecánica vigente.** La historia va aparte. Al limpiarlo, la tabla regla por regla se hace ANTES del commit.
- **El laptop es uno solo.** Las suites pesadas van de a una y se coordinan con el custodio.
- **Cada respuesta al dueño empieza con la fecha y hora del laptop**, leídas del reloj.
- **Cuando la sesión es larga se avisa** (primer resumen automático o cierre de tramo) y se propone un prompt mínimo que apunte a archivos.
- **Cada proyecto desarrolla su negocio primero** (dueño, 2026-11-27 10:21: «primero hacemos que todo lo que es de negocio quede implementado y luego hacemos la capa de seguridad u otra que sea necesaria»). La capa común de acceso y perfiles espera; la seguridad propia de cada pieza y su gate, no.
<!-- metodo-comun:fin -->

> **AVISO DEL ECOSISTEMA — 2026-09-07.** Hay un mensaje para este proyecto en
> `AVISO_ECOSISTEMA_2026-09-07.md` (raíz del repositorio). En dos frases: *el dueño no es intermediario
> entre Claude y Codex: todo encargo y relevo pasa por `tools/codex_relevo.ps1`*, y *quien está en el
> sandbox tiene que poder ejecutar el gate del proyecto: Windows por defecto, WSL sólo con gate Linux
> declarado*. **Léelo antes del próximo despacho a Codex.** Estándar §4.3 (v1.9).
## Workspace sólo Rust

Decisión del dueño, 2026-10-16 22:00: se retiró el puente PyO3 `bindings/seclib-py`, junto
con PyO3 y los 2 `ignore` de sus avisos en `deny.toml`. Ningún comando de cargo necesita
`PYO3_PYTHON` ni un Python concreto. El único consumidor medido, A_Remuneraciones, usa sólo
`seclib-core`.

- **Compilación sin el puente:** `NO MEDIDO` hasta el tramo 6 de A_Seguridad (pieza T6-P4), que
  espera turno de compilación.
- **Referencia del comportamiento esperado:** la implementación Python se retiró del laptop el
  2026-10-16 (decisión del dueño de las 22:09). Su código sigue en GitHub,
  `jriveros64/seclib-python` en `8a4ee65`.
- **Piezas candidatas del primer tramo:** están en `TRAMOS.md`, todas `NO INICIADA`. Se
  desarrollan cuando el dueño reactive este repositorio.

## Memoria central de errores

La fuente unica de aprendizaje entre proyectos esta en:

`C:\Users\DELL\A_Desarrollo_SAAS`

Antes de modificar codigo, migraciones, scripts, seguridad, datos, workers, UI,
integraciones o infraestructura local, consulta la bitacora central:

```powershell
Push-Location C:\Users\DELL\A_Desarrollo_SAAS
python .\tools\bitacora.py search "<tema del cambio>"
Pop-Location
```

No copies fichas ni indices dentro de este repositorio. Si aparece un error nuevo
o recurrente, registralo en la bitacora central. Esta consulta es solo lectura y
no autoriza modificar otros proyectos.
