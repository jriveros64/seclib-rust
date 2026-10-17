# AGENTS.md

<!-- metodo-comun:inicio (plantilla de A_Desarrollo_SAAS, bitacora_aprendizaje/plantillas/BLOQUE_METODO_CAPA3.md; no editar aqui: se reemplaza entero) -->
## Método de trabajo: uno solo para todos los proyectos

Por decisión del dueño (2026-10-16): «Un sola manera de trabajar».
- **Norma:** `C:\Users\DELL\A_Desarrollo_SAAS\bitacora_aprendizaje\lecciones\ESTANDAR_METODO.md`, por secciones.
- **Lo vigente:** `C:\Users\DELL\A_Desarrollo_SAAS\bitacora_aprendizaje\avisos\2026-10-16_como_se_trabaja_termino_a_priori_y_cuatro_criterios.md`, que se lee primero.

Resumen, sin reemplazar esas fuentes:
- **El producto es real y 100 % funcional, no un MVP.** Cada tramo nace con su término a priori: piezas, total, cómo se acepta cada una, quién mide y un máximo de 3 rondas por pieza. Si en la tercera no pasa, la pieza queda BLOQUEADA y decide el dueño.
- **El avance es ACEPTADAS / total**, nunca un porcentaje. CERRADO lo declara sólo el dueño.
- **Al cerrar cada tramo se miden las 4 E.** Lo no medido se escribe NO MEDIDO.
  - **eficaz:** cumple el objetivo definido;
  - **eficiente:** el camino más corto;
  - **económico:** el costo real de Codex, sacado del rollout;
  - **aséptico:** limpio y sin parches. Un parche se informa como parche.
- **Antes de cada despacho a Codex** se comprueba el `config.toml` en uso: `gpt-5.6-sol` / `medium`, sin `service_tier`. Se agrupan comandos y no se acota la revisión.
- **Este `AGENTS.md` lleva sólo mecánica vigente.** La historia va aparte. Al limpiarlo, la tabla regla por regla se hace ANTES del commit.
- **El laptop es uno solo.** Las suites pesadas van de a una y se coordinan con el custodio.
- **Cada respuesta al dueño empieza con la fecha y hora del laptop**, leídas del reloj.
- **Cuando la sesión es larga se avisa** (primer resumen automático o cierre de tramo) y se propone un prompt mínimo que apunte a archivos.
- **Mientras A_Budget no termine, sólo A_Budget desarrolla;** los demás dejan lista la arquitectura (dueño, 2026-10-16 19:11).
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
