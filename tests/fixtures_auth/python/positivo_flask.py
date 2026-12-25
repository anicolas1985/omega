from flask import Flask, jsonify

app = Flask(__name__)


# ruleid: omega-auth-python-flask-ruta-sin-autenticacion
@app.route("/usuarios")
def usuarios():
    return jsonify([])


# ruleid: omega-auth-python-flask-ruta-sin-autenticacion
@app.route("/usuarios", methods=["POST"])
def crear_usuario():
    return jsonify({})


# ruleid: omega-auth-python-flask-ruta-sin-autenticacion
@app.delete("/usuarios/<int:id>")
def borrar_usuario(id):
    return jsonify({})
