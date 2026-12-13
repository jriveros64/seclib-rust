"""Corre una herramienta del metodo desde una revision fija, no desde la copia de trabajo. 0 tokens; biblioteca
estandar.

Acuerdo 4D minimo, aprobado por el duenio el 2026-11-24 a las 11:08: cada proyecto fija la revision del metodo que
usa, y las herramientas salen de esa revision. Asi una edicion a medias del metodo no cambia el veredicto de un
proyecto, y un cambio de forma del metodo le llega al proyecto solo cuando el decide actualizar (Codex MIN4D-R1-H02 y
4D-R5-H05, relevos/20261124_102954).

Este programa vive fuera de lo que lanza: el proyecto lo copia tal cual a su repositorio.

Uso:
    python -I lanzar_metodo.py --metodo <repo del metodo> --pin <archivo> [--pin-en <rev>] -- <herramienta.py> [args...]

- El archivo de pin es un JSON con una sola clave: {"metodo": "master"} o {"metodo": "<huella de 40 o 64
  hexadecimales>"}. Con --pin-en se lee de esa revision del repositorio de la carpeta actual (git show <rev>:<archivo>);
  sin el, del disco.
- **Version unica** (duenio, 2026-12-04 12:44: «avanza con una unica version»; el pin por proyecto «era momentaneo»):
  "master" es la punta commiteada de master del repositorio del metodo, resuelta en cada corrida. Nunca la copia de
  trabajo. La linea «metodo vigente en <sha>» dice que revision juzgo. Una huella fija queda sólo para reproducir una
  corrida pasada.
- Saca `tools/` de esa revision del metodo, y `bitacora_aprendizaje/fichas/` si la revision la tiene, a una carpeta
  temporal, corre la herramienta con este Python y -I, en la
  carpeta actual, y devuelve su exit tal cual. La carpeta se borra al terminar.
- A la herramienta le pasa por entorno LANZAR_METODO_REPO=<--metodo, absoluto> (E3V-09, herr-sello-e3v09,
  2026-12-10): avance_menu compara con la historia de master de ese repositorio el sello de revisar_encargo del pie.

Exit: el de la herramienta. 2 NO CORRIO si el pin no se lee o no tiene la forma, si la revision no esta en el
repositorio del metodo (hay que sincronizarlo), o si la herramienta no esta en esa revision.
"""
import argparse
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

RE_HUELLA = re.compile(r"[0-9a-f]{40}([0-9a-f]{24})?")
VIGENTE = "master"


class NoCorrio(Exception):
    pass


def git(carpeta, *args):
    r = subprocess.run(["git", "--no-replace-objects", "-C", carpeta] + list(args), capture_output=True)
    if r.returncode:
        raise NoCorrio("git %s salio con %d: %s" % (" ".join(args[:2]), r.returncode,
                                                    r.stderr.decode("utf-8", "replace").strip()[:200]))
    return r.stdout


def revision_del_pin(pin, pin_en):
    """La huella que fija el proyecto. NoCorrio si el archivo no se lee o no tiene justo la forma."""
    try:
        if pin_en:
            datos = git(".", "show", "%s:%s" % (pin_en, pin.replace(os.sep, "/")))
        else:
            with open(pin, "rb") as h:
                datos = h.read()
        obj = json.loads(datos.decode("utf-8"))
    except (OSError, ValueError) as e:
        raise NoCorrio("no se pudo leer el pin %s: %s" % (pin, e))
    if (not isinstance(obj, dict) or list(obj) != ["metodo"]
            or not (obj["metodo"] == VIGENTE or RE_HUELLA.fullmatch(str(obj["metodo"])))):
        raise NoCorrio('el pin %s no es {"metodo": "master"} ni {"metodo": "<huella>"}' % pin)
    return obj["metodo"]


def resolver(metodo, revision):
    """La huella que se corre: "master" es la punta commiteada de master del metodo, leida ahora."""
    if revision != VIGENTE:
        return revision
    return git(metodo, "rev-parse", "--verify", "refs/heads/master^{commit}").decode("ascii").strip()


FICHAS = "bitacora_aprendizaje/fichas"


def extraer(metodo, revision, destino):
    """tools/ de esa revision del metodo, y sus fichas si las tiene, escritos en destino. NoCorrio si la revision no
    esta. Las fichas son las que diluvio_desviacion.py lee para comprobar las citas de consulta_memoria
    (Codex, relevos/20261209_224745, H2): de la misma revision que el programa, nunca de otra copia."""
    if git(metodo, "cat-file", "-t", revision).strip() != b"commit":
        raise NoCorrio("%s no es un commit del metodo" % revision)
    con_fichas = bool(git(metodo, "ls-tree", "-d", revision, FICHAS).strip())
    crudo = git(metodo, "archive", "--format=tar", revision, "tools", *([FICHAS] if con_fichas else []))
    with tarfile.open(fileobj=io.BytesIO(crudo)) as tar:
        tar.extractall(destino, filter="data")
    return os.path.join(destino, "tools")


def _argumentos(argv):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--metodo", required=True)
    p.add_argument("--pin", required=True)
    p.add_argument("--pin-en")
    p.add_argument("orden", nargs=argparse.REMAINDER)
    a = p.parse_args(argv)
    a.orden = a.orden[1:] if a.orden[:1] == ["--"] else a.orden
    if not a.orden:
        p.error("falta la herramienta despues de --")
    return a


def main(argv=None):
    a = _argumentos(sys.argv[1:] if argv is None else argv)
    carpeta = tempfile.mkdtemp(prefix="lanzar_metodo_")
    try:
        pedida = revision_del_pin(a.pin, a.pin_en)
        revision = resolver(a.metodo, pedida)
        programa = os.path.join(extraer(a.metodo, revision, carpeta), a.orden[0])
        if not os.path.isfile(programa):
            raise NoCorrio("la revision %s del metodo no tiene tools/%s" % (revision[:12], a.orden[0]))
        print("metodo %s en %s: %s" % ("vigente" if pedida == VIGENTE else "fijado", revision, a.orden[0]), flush=True)
        entorno = dict(os.environ, LANZAR_METODO_REPO=os.path.abspath(a.metodo))
        return subprocess.run([sys.executable, "-I", programa] + a.orden[1:], env=entorno).returncode
    except NoCorrio as e:
        print("NO CORRIO: lanzar_metodo: %s" % e, flush=True)
        return 2
    finally:
        shutil.rmtree(carpeta, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
