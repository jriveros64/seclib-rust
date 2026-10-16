# AGENTS.md
> **AVISO DEL ECOSISTEMA — 2026-09-07.** Hay un mensaje para este proyecto en
> `AVISO_ECOSISTEMA_2026-09-07.md` (raíz del repositorio). En dos frases: *el dueño no es intermediario
> entre Claude y Codex: todo encargo y relevo pasa por `tools/codex_relevo.ps1`*, y *quien está en el
> sandbox tiene que poder ejecutar el gate del proyecto: Windows por defecto, WSL sólo con gate Linux
> declarado*. **Léelo antes del próximo despacho a Codex.** Estándar §4.3 (v1.9).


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
