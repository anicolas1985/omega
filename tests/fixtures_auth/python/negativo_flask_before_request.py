from flask import Flask, abort, jsonify, request

app = Flask(__name__)


@app.before_request
def exigir_token():
    if not request.headers.get("Authorization"):
        abort(401)


# ok: omega-auth-python-flask-ruta-sin-autenticacion
@app.route("/protegida")
def protegida():
    return jsonify([])
