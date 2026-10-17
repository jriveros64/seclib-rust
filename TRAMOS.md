# Tramos de seclib-rust

Forma de trabajo: `A_Desarrollo_SAAS\bitacora_aprendizaje\avisos\2026-10-16_como_se_trabaja_termino_a_priori_y_cuatro_criterios.md`.

## Estado

**Sin tramo abierto.** El desarrollo está en pausa: mientras A_Budget no termine, sólo A_Budget
desarrolla (dueño, 2026-10-16 19:11). Lo que sigue son las **piezas candidatas** del primer
tramo, registradas el 2026-10-16 por decisión del dueño de las 22:00: «informas a los proyectos
respectivos del hueco para que lo corrijan luego». Todas están `NO INICIADA`.

Cuando el dueño reactive este repositorio, el primer tramo nace de esta lista con su término a
priori: qué piezas entran, cómo se acepta cada una (una prueba que cae sin el arreglo y un
arreglo que cae sin su prueba), quién mide y un máximo de 3 rondas por pieza.

## Origen y alcance

- **Fuente:** `A_Seguridad/ANALISIS_PARIDAD_SECLIB_2026-10-16.md` (commit `1f1371e` de
  A_Seguridad), que comparó este repositorio con la implementación Python.
- **Cómo se midió:** lectura estática hecha por un agente. **No se ejecutó ninguna prueba.** Los
  huecos A1 y A2 los releyó una segunda persona; el resto no tiene esa segunda lectura y se
  vuelve a verificar al abrir el tramo.
- **Referencia del comportamiento esperado:** `jriveros64/seclib-python` en `8a4ee65`, en
  GitHub. La carpeta local se borró el 2026-10-16 por decisión del dueño (22:09). `PY:` quiere
  decir `seclib/<archivo>` en ese commit.
- **Rutas de este repositorio:**
  - `RS:` es `crates/seclib-core/src/`;
  - `PT:` es `crates/seclib-core/tests/parity_tests.rs`;
  - `SRV:` es `server/seclib-server/src/main.rs`.
- **Consumidor conocido:** A_Remuneraciones usa `seclib-core` fijado por `rev`. Según la medición
  del custodio a-desarrollo-saas-b3 (grep sobre `A_Remuneraciones/rust/crates`), sólo llama a
  `files::validate_identity`, `process_xlsx` y `sanitize_filename` (`payroll_inputs.rs:237, 239,
  345`). No llama a `log_audit` ni a `process_pdf`, así que **A1 y A2 no lo alcanzan por esas
  llamadas**. Sí lo alcanza **M8**. El aviso a ese proyecto ya está en A_Remuneraciones `ef9388d`.

## Piezas candidatas

### Severidad alta

| # | Hueco | Dónde | Referencia | Estado |
|---|---|---|---|---|
| A1 | La redacción de logs no recorre estructuras anidadas, y `log_audit` emite `details` como una sola cadena: un `password` dentro de `details` sale en claro | `RS:logging.rs:95-212`, `:214-221` | `PY:logging.py:49`, `:112` (recursa en diccionarios y listas) | `NO INICIADA` |
| A2 | `process_pdf` no detecta JavaScript ni Launch cuando `/Annots` o `/A` son referencias indirectas, porque usa `as_array()` y `as_dict()` sin resolver el objeto. La detección se puede eludir | `RS:files.rs:451`, `:465` (función en `:372`) | `PY:files.py:286` | `NO INICIADA` |
| A3 | No hay middleware HTTP reutilizable (cabeceras, CSRF, CORS, errores, guarda de rutas): todo son funciones privadas de un binario sin `lib.rs`, y ninguna aplicación lo puede importar | `SRV` | `PY:middleware.py`, `PY:authz.py` | `NO INICIADA` |

### Severidad media

| # | Hueco | Dónde | Referencia | Estado |
|---|---|---|---|---|
| M1 | `SecureClient` no convierte 4xx/5xx en error, así que el circuit breaker nunca abre por 5xx | `RS:http.rs:455` | `PY:http.py:232` | `NO INICIADA` |
| M2 | `SessionManager` no emite ni borra la cookie `__Host-Session` con sus atributos | `RS:auth.rs:291`, `:329`, `:363` | `PY:auth.py:118` | `NO INICIADA` |
| M3 | `configure_logging` no filtra por nivel: emite debug y trace | `RS:logging.rs:223` | `PY:logging.py:117` | `NO INICIADA` |
| M4 | La cuarentena conserva la extensión original del archivo | `RS:files.rs:47` | `PY:files.py:43` | `NO INICIADA` |
| M5 | El anti-replay del webhook no tiene una prueba válida: la que existe falla por dos causas a la vez | `RS:http.rs:599`; `PT:519`, `PT:157` | `PY:http.py:355` | `NO INICIADA` |
| M6 | `is_password_pwned` devuelve `Err` en vez de cerrar seguro | `RS:auth.rs:416` (`PT:190` usa la red real) | `PY:auth.py:221` | `NO INICIADA` |
| M7 | La configuración usa otros nombres de variables que Python (`SECLIB_*` y `seclib.toml`, frente a `OIDC_*`, `MASTER_KEY` y `.env`) | `RS:config.rs:10`, `:54` | `PY:secrets.py:5`, `:29` | `NO INICIADA` |
| M8 | `validate_identity` no tiene ninguna prueba en Rust. **Lo llama A_Remuneraciones** (`payroll_inputs.rs`) | `RS:files.rs:59` | `PY:files.py:62` | `NO INICIADA` |
| M9 | El nonce del CSP no llega al handler, así que no se puede usar | `SRV` | `PY:middleware.py` (`SecurityHeadersMiddleware`) | `NO INICIADA` |
| M10 | No se capturan los pánicos | `SRV` | `PY:middleware.py` (`global_exception_handler`) | `NO INICIADA` |

### Severidad baja

| # | Hueco | Dónde | Referencia | Estado |
|---|---|---|---|---|
| B1 | `aud` como arreglo y fallback a `realm_access`: cierran seguro, pero rompen tokens de Keycloak | `RS:auth.rs:166`, `RS:authz.rs:48` | `PY:auth.py:31`, `PY:authz.py:83` | `NO INICIADA` |
| B2 | Bordes IPv6 en la protección SSRF | `RS:http.rs:45` | `PY:http.py:33` | `NO INICIADA` |
| B3 | Sin normalización NFKC al sanear nombres de archivo | `RS:files.rs:19` | `PY:files.py:28` | `NO INICIADA` |
| B4 | Sin timeout de conexión con ClamAV | `RS:files.rs:227` | `PY:files.py:198` | `NO INICIADA` |
| B5 | Largo de KEK y DEK: Rust exige una KEK de 32 bytes | `RS:crypto.rs:20`, `:39` | `PY:crypto.py:25`, `:34` | `NO INICIADA` |
| B6 | Falta `check_prod_debug` | — | `PY:middleware.py:14` | `NO INICIADA` |
| B7 | Falta el kit de pruebas (11 símbolos). No afecta a producción | — | `PY:testing.py` | `NO INICIADA` |

### Hallazgos de la auditoría del 2026-08-12 que siguen vigentes

Según el mismo análisis; fuente: `A_Seguridad/AUDITORIA_LINEA_BASE_2026-08-12.md`.

| # | Hallazgo | Estado |
|---|---|---|
| H1 | No hay prueba de unicidad del nonce (`RS:crypto.rs`) | `NO INICIADA` |
| H2 | La prueba RLS pasa sin base de datos y sin asertar (`PT:789`) | `NO INICIADA` |
| H7 | `PARIDAD.md` declara 20 pruebas y hay 27 | `NO INICIADA` |
| H9 | `RS:auth/rate_limit.rs` no está declarado como módulo, y el limitador del servidor no está conectado a ningún router | `NO INICIADA` |

### Avisos de seguridad de dependencias

| # | Hallazgo | Estado |
|---|---|---|
| D1 | `cargo deny --offline check advisories` reprueba por 5 avisos no ignorados: RUSTSEC-2026-0258 (`h2` 0.4.15) y RUSTSEC-2026-0285, -0346, -0348 y -0349 (`rustls` 0.23.41, que llega por `reqwest`). **Lo medido:** en el monorepo de A_Seguridad (`seclib-rs`) el 2026-10-16 a las 22:08, con el puente y sin él. Aquí el `Cargo.lock` fija las mismas versiones de `h2` y `rustls`, pero deny no se ha corrido (`NO MEDIDO`). A_Remuneraciones tiene registrado su propio PT-70, «Cuatro avisos de seguridad contra rustls, publicados después de la entrega (2026-10-14)»; no se midió si es el mismo caso | `NO INICIADA` |
