# AGENTS.md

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
