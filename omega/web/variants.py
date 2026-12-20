"""Catálogo de variantes y perfiles. Los argumentos se construyen con las recetas del motor."""
import json
import sqlite3
import shlex
from uuid import uuid4

from .. import control_commands as recipes, data, engines
from ..errores import EntradaInvalida


def initialize(con):
    con.executescript("""
        CREATE TABLE IF NOT EXISTS scan_variants(
          id TEXT PRIMARY KEY, template TEXT NOT NULL, name TEXT NOT NULL,
          parameter TEXT NOT NULL, included INTEGER NOT NULL, blocking INTEGER NOT NULL,
          active INTEGER NOT NULL, creator TEXT NOT NULL, created TEXT NOT NULL,
          UNIQUE(template,name));
        CREATE TABLE IF NOT EXISTS scan_profiles(
          id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT NOT NULL, selection TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS scan_members(
          eid TEXT PRIMARY KEY, root TEXT NOT NULL, profile TEXT NOT NULL, policy TEXT NOT NULL);
        CREATE INDEX IF NOT EXISTS scan_members_root ON scan_members(root);
    """)


def flag(value):
    if type(value) is not bool:
        raise EntradaInvalida("La selección debe ser verdadera o falsa.")
    return value


def label(value):
    if not isinstance(value, str) or not value.strip() or len(value)>100 or not value.isprintable():
        raise EntradaInvalida("Nombre inválido.")
    return value.strip()


def catalog(con):
    configured = recipes.settings(con)
    defaults = {key: dict(id=key, template=key, name=name, motor=motor,
                          parameter=configured.get(key,""), included=True, blocking=False,
                          active=True, predefined=True, creator=None, created=None)
                for key,(name,motor) in engines.CHECKS.items() if key!="checkov"}
    for row in con.execute("SELECT * FROM scan_variants ORDER BY name"):
        item = dict(row)
        item.update(motor=engines.CHECKS[item["template"]][1], predefined=item["id"] in defaults)
        for field in ("included","blocking","active"):
            item[field]=bool(item[field])
        if item["predefined"]:
            item["parameter"]=configured.get(item["template"],"")
        defaults[item["id"]]=item
    if "dast" not in engines.enabled_names():
        return {k: v for k, v in defaults.items() if v["motor"] != "dast"}
    return defaults


# Perfiles de la especificación v1 (§7). Los mantiene OMEGA: se rehacen con los controles habilitados en este
# entorno (un motor sin imagen no entra) y no se pueden editar ni borrar desde la interfaz.
PERFILES_SPEC = {
    "core-only": ("Solo núcleo: SBOM, SCA, SAST, secretos e IaC",
                  ("sbom", "sca", "sast", "secrets", "iac")),
    "full-api-containers": ("Completo con API y contenedores: núcleo, dotnet, imagen, openapi (spectral, schemathesis) y DAST",
                            ("sbom", "sca", "sast", "secrets", "iac", "dotnet", "image", "spectral", "schemathesis", "dast")),
}


def perfiles_spec(con):
    disponibles = catalog(con)
    for key, (descripcion, checks) in PERFILES_SPEC.items():
        seleccion = {c: None for c in checks if c in disponibles and disponibles[c]["active"]}
        try:
            con.execute("""INSERT INTO scan_profiles VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                description=excluded.description,selection=excluded.selection""",
                        (key, key, descripcion, json.dumps(seleccion)))
        except sqlite3.IntegrityError:
            pass  # Ya hay un perfil propio con ese nombre: se respeta.


def listing():
    with data.connect() as con:
        perfiles_spec(con)
        variants=list(catalog(con).values())
        for v in variants:
            motor=v["motor"]
            v["command"]=shlex.join(recipes.command(motor,[v["template"]],v["parameter"]))
            v["options"]=recipes.OPTIONS.get(motor, ("timeout", []))
        profiles=[{**dict(r),"selection":json.loads(r["selection"])} for r in con.execute("SELECT * FROM scan_profiles ORDER BY name")]
    return dict(variants=variants, profiles=profiles)


def save_variant(obj, actor):
    template=obj.get("template")
    if template not in engines.CHECKS or template=="checkov":
        raise EntradaInvalida("Plantilla inválida.")
    motor=engines.CHECKS[template][1]
    if motor == "dast" and motor not in engines.enabled_names():
        raise EntradaInvalida("DAST no está habilitado en este entorno.")
    value=obj.get("parameter","")
    if not isinstance(value,str):
        raise EntradaInvalida("Parámetro inválido.")
    recipes.command(motor,[template],value)
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        current=catalog(con)
        key=obj.get("id") or "var-"+uuid4().hex
        old=current.get(key)
        if obj.get("id") and (not old or old["template"]!=template):
            raise EntradaInvalida("La variante no pertenece al control.")
        name=old["name"] if old and old["predefined"] else label(obj.get("name"))
        con.execute("""INSERT INTO scan_variants VALUES(?,?,?,?,?,?,?,?,?)
          ON CONFLICT(id) DO UPDATE SET name=excluded.name,parameter=excluded.parameter,
          included=excluded.included,blocking=excluded.blocking,active=excluded.active""",
          (key,template,name,value,flag(obj.get("included",True)),flag(obj.get("blocking",False)),
           flag(obj.get("active",True)),actor,data.now()))
    return key


def resolve(con, selection):
    variants=catalog(con)
    if not isinstance(selection,dict) or not 1<=len(selection)<=128:
        raise EntradaInvalida("Elegí entre uno y 128 controles.")
    result=[]
    for key,override in selection.items():
        v=variants.get(key)
        if not v or not v["active"]:
            raise EntradaInvalida("La selección contiene una variante inactiva o inexistente.")
        result.append({**v,"blocking":v["blocking"] if override is None else flag(override)})
    return result


def save_profile(obj):
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        key=obj.get("id") or "perfil-"+uuid4().hex
        if key in PERFILES_SPEC or obj.get("name") in PERFILES_SPEC:
            raise EntradaInvalida("Los perfiles de la especificación los mantiene OMEGA.")
        if obj.get("delete"):
            if con.execute("SELECT 1 FROM schedules WHERE json_extract(payload,'$.profile_id')=?", (key,)).fetchone():
                raise EntradaInvalida("El perfil está en uso en una programación.")
            con.execute("DELETE FROM scan_profiles WHERE id=?", (key,))
        else:
            resolve(con,obj.get("selection"))
            con.execute("""INSERT INTO scan_profiles VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET
                name=excluded.name,description=excluded.description,selection=excluded.selection""",
                (key,label(obj.get("name")),str(obj.get("description",""))[:500],json.dumps(obj["selection"])))
    return key


def launch(obj, on_create=None, pinned=None):
    with data.connect() as con:
        con.execute("BEGIN IMMEDIATE")
        profile=obj.get("profile_id") or ""
        row=con.execute("SELECT selection FROM scan_profiles WHERE id=?", (profile,)).fetchone()
        if profile and not row:
            raise EntradaInvalida("Perfil inexistente.")
        selection=obj.get("selection", json.loads(row[0]) if row else {})
        items=pinned if pinned is not None else resolve(con,selection)
        # Las recetas base se agrupan como antes; las variantes propias tienen ejecución independiente.
        base=[v for v in items if v["predefined"]]
        groups=([base] if base else [])+[[v] for v in items if not v["predefined"]]
        root=None
        for group in groups:
            checks=[v["template"] for v in group]
            motors={v["motor"] for v in group}
            values={v["template"]:v["parameter"] for v in group}
            commands={m:recipes.configured_command(m,checks,values) or engines.scan_command(m,checks) for m in motors}
            eid=data.create(obj["input_id"],obj.get("priority","normal"),obj.get("repository_id"),
                            source_name=obj.get("source_name",""),branch=obj.get("branch",""),
                            checks=checks,frozen=commands,transaction=con)
            root=root or eid
            # Envío a DefectDojo pedido en el formulario: misma cola que las programadas.
            # Solo sin on_create: las programadas ya registran su evaluación en record() (evita doble inserción).
            if obj.get("defectdojo") is True and on_create is None:
                con.execute("INSERT OR IGNORE INTO defectdojo_scheduled VALUES(?,?)",(eid,"ad-hoc"))
            policy=[{**v,"digest":engines.enabled_images()[v["motor"]]} for v in group]
            con.execute("INSERT INTO scan_members VALUES(?,?,?,?)",(eid,root,profile,json.dumps(policy)))
        if on_create:
            on_create(con,root)
        return root

def preview(obj):
    template=obj.get("template")
    if template not in engines.CHECKS:
        raise EntradaInvalida("Plantilla inválida.")
    return shlex.join(recipes.command(engines.CHECKS[template][1],[template],obj.get("parameter","")))
