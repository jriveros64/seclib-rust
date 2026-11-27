# Encargo: tramo1-conexion-metodo, seclib-rust se conecta al método en el servidor

**Quién lo despacha:** `custodio-metodo-servidor`, 2026-11-26 22:0x. El dueño, 19:21: «porque no lo abrimos como lo que es un proyecto independiente los administra tu y los demas proyectos le hacen sus requerimientos a traves de ti». El custodio es `custodio-metodo-servidor`. Las otras sesiones le piden lo que necesiten por PARA en el registro del método. Rige la v1.29.

**Por qué primero esto:** el servicio común de acceso (M-32, decisión 10.2 del dueño: vive aquí) es una pieza grande y de seguridad. Antes de construirla, el repositorio tiene que unir por la puerta de las 4 D y tener un gate medido en Linux. Hoy no tiene ninguna de las dos cosas, y `TRAMOS.md` deja la compilación sin PyO3 como `NO MEDIDO`.

**Qué se pide:**
1. **Capa 3 en Linux:** `AGENTS.md` cambia las rutas de Windows por las del servidor (`~/metodo/A_Desarrollo_SAAS`, `~/proyectos/seclib-rust` y el remoto `servidor` = `~/git/seclib-rust.git`). Se borra la regla vencida «mientras A_Budget no termine, sólo A_Budget desarrolla», porque el dueño levantó la parada el 2026-11-26 a las 10:20. El bloque común sale de `plantillas/BLOQUE_METODO_CAPA3.md` vigente.
2. **Gate medido en Linux:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` y `cargo deny check`, cada uno con su exit leído directo. El resultado queda en `evidencia/gate/`. Si `cargo deny` reprueba por un aviso, **no se cambia ninguna dependencia:** se informa y se lo lleva el custodio al dueño.
3. **La puerta de M-30:** `tools/lanzar_metodo.py` copiado tal cual, `tools/metodo_pin.json` con una revisión del método que incluya la v1.29, `tools/techo_duplicados.json` medido y la sección «Las 4 D» de AGENTS.md con el comando. La prueba en vivo de los seis casos se hace en un clon desechable, y el acta va en `evidencia/4d/`.
4. **TRAMOS.md:**
   - el estado pasa a «tramo 1 abierto, conexión al método»;
   - el **tramo 2** queda como el servicio común de acceso (M-32), y el **tramo 3**, los 20 huecos de paridad;
   - M8 se marca como prioritario, porque alcanza a A_Remuneraciones.

**Límites que se declaran:** A_Remuneraciones consume `seclib-core` por `git` + `rev = 5eb19c8` desde GitHub. Nada de este tramo publica en GitHub: eso es hacia afuera y lo decide el dueño.

alcance_lineas: 700
alcance_archivos: 10
alcance_rutas: AGENTS.md, TRAMOS.md, tools/, evidencia/
