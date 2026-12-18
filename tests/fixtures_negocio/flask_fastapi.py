import jwt
from flask import Flask, request
from fastapi import FastAPI, Depends

app = FastAPI()
flask_app = Flask(__name__)


# authz ausente
@flask_app.route("/cuentas/<id>", methods=["DELETE"])  # ESPERA omega-negocio-py-authz-ausente
def borrar(id):
    return "", 204


@app.post("/cuentas")  # ESPERA omega-negocio-py-authz-ausente
async def crear(cuerpo: dict):
    return cuerpo


# IDOR
@flask_app.route("/cuentas/<id>")
@login_required
def ver(id):
    return Cuenta.query.get(id)  # ESPERA omega-negocio-py-idor


# mass assignment
@flask_app.route("/usuarios", methods=["POST"])
@login_required
def alta():
    u = Usuario(**request.json)  # ESPERA omega-negocio-py-mass-assignment
    return u


@app.put("/perfil")
async def perfil(body: dict, usuario=Depends(actual)):
    u = Usuario(**body.dict())  # ESPERA omega-negocio-py-mass-assignment
    return u


# precio del cliente
@flask_app.route("/ordenes", methods=["POST"])
@login_required
def orden():
    precio = request.json["precio"]  # ESPERA omega-negocio-py-precio-cliente
    cantidad = request.form.get("cantidad")  # ESPERA omega-negocio-py-precio-cliente
    return precio, cantidad


# carrera
@flask_app.route("/retirar", methods=["POST"])
@login_required
def retirar(monto):
    c = Cuenta.query.filter_by(usuario=current_user.id).first()
    if c.saldo >= monto:  # ESPERA omega-negocio-py-carrera
        c.saldo -= monto
        db.session.commit()


# salto de estado
@flask_app.route("/ordenes/<oid>/estado", methods=["POST"])
@login_required
def estado(oid):
    o = Orden.query.filter_by(id=oid, dueno=current_user.id).first()
    o.estado = request.json["estado"]  # ESPERA omega-negocio-py-salto-estado
    db.session.commit()


# JWT
t1 = jwt.encode({"id": 1}, "secreto-fijo-1234")  # ESPERA omega-negocio-py-jwt-secreto-fijo
t2 = jwt.decode(token, "secreto-fijo-1234", algorithms=["HS256"])  # ESPERA omega-negocio-py-jwt-secreto-fijo
t3 = jwt.encode({"id": 1}, clave, algorithm="none")  # ESPERA omega-negocio-py-jwt-alg-none
t4 = jwt.decode(token, clave, algorithms=["HS256", "none"])  # ESPERA omega-negocio-py-jwt-alg-none
t5 = jwt.decode(token, options={"verify_signature": False})  # ESPERA omega-negocio-py-jwt-alg-none

# --- SEGURO
@flask_app.route("/seguro/<id>", methods=["DELETE"])
@login_required
def borrar_ok(id):
    return "", 204


@app.post("/seguro")
async def crear_ok(cuerpo: dict, usuario=Depends(actual)):
    return cuerpo


@app.get("/publico")
async def leer():
    return 1


@flask_app.route("/mis/<id>")
@login_required
def ver_ok(id):
    c = Cuenta.query.get(id)
    if c.dueno != current_user.id:
        return "", 403
    return c


@flask_app.route("/usuarios2", methods=["POST"])
@login_required
def alta_ok():
    datos = request.json
    return Usuario(nombre=datos["nombre"], email=datos["email"])


@flask_app.route("/ordenes2", methods=["POST"])
@login_required
def orden_ok():
    p = Producto.query.get(request.json["producto_id"])
    return Orden(producto=p.id, precio=p.precio)


@flask_app.route("/retirar2", methods=["POST"])
@login_required
def retirar_ok(monto):
    with db.session.begin():
        c = Cuenta.query.with_for_update().filter_by(usuario=current_user.id).first()
        if c.saldo >= monto:
            c.saldo -= monto


@flask_app.route("/ordenes/<oid>/pagar", methods=["POST"])
@login_required
def pagar(oid):
    o = Orden.query.filter_by(id=oid, dueno=current_user.id).first()
    if o.estado != "creada":
        return "", 409
    o.estado = "pagada"
    db.session.commit()


s1 = jwt.encode({"id": 1}, SECRETO)
s2 = jwt.decode(token, SECRETO, algorithms=["HS256"])
