"""Brechas de planificación por evaluación, función y tecnología detectada."""
import json
from .. import data, engines
from . import deteccion, source
from .control_library import INFO


def profile_for(input_id):
    if input_id == "demo":
        if data.FIXTURE.is_dir():
            return deteccion.detectar_repo(data.FIXTURE)
        return None
    return source.profile_archive(data.ROOT / "inputs" / (input_id + ".zip"))


def desired_functions(con, extra=()):
    row = con.execute("SELECT value FROM v3_check_defaults WHERE id=1").fetchone()
    return set(json.loads(row[0]) if row else engines.CHECKS).union(extra)


def funciones_deseadas(extra=()):
    """Funciones que se quieren cubrir por defecto, con su propia conexión."""
    with data.connect() as con:
        return desired_functions(con, extra)


def missing(profile, paths, desired):
    candidates = {row["motor"] for row in source.scan_choices(profile, paths)}
    enabled = set(engines.enabled_names())
    groups = {}
    for key in desired:
        if key == "image" and not any(path.rsplit("/", 1)[-1].lower() == "omega-imagen.tar" for path in paths):
            continue  # Sin una imagen exportada, el control no aplica.
        if key in INFO:
            groups.setdefault(INFO[key][0], set()).add(key)
    gaps = []
    for group, checks in groups.items():
        if group == "IaC" and not profile.marcos_iac:
            continue
        if group in {"SAST", "Flujo de datos", "Paquetes sospechosos"}:
            if not profile.lenguajes:
                gaps.append((group, "Lenguaje sin identificar"))
            for language in profile.lenguajes:
                if not any(engines.CHECKS[k][1] in candidates and language in
                           engines.extended.check_languages(k, engines.CHECKS[k][1]) for k in checks):
                    gaps.append((group, language))
        elif not any((k == "data-rules" and "semgrep" in enabled) or
                     engines.CHECKS[k][1] in candidates for k in checks):
            technology = ("Imagen OCI/Docker (omega-imagen.tar)" if group == "Imagen" else
                          ", ".join(sorted(set(profile.tecnologias + profile.lenguajes))) or "Fuente sin tecnología identificada")
            gaps.append((group, technology))
    return gaps


def listing():
    with data.connect() as con:
        return [dict(r) for r in con.execute("""
          SELECT b.capability,b.technology,b.evaluation_id,e.created,e.repository,e.branch,e.source_name
          FROM coverage_backlog b JOIN evaluation_display e ON e.id=b.evaluation_id
          ORDER BY e.created DESC,b.capability,b.technology LIMIT 500""")]
