from flask import Flask, jsonify
from flask_httpauth import HTTPBasicAuth
from flask_jwt_extended import jwt_required
from flask_login import login_required

app = Flask(__name__)
auth = HTTPBasicAuth()


# ok: omega-auth-python-flask-ruta-sin-autenticacion
@app.route("/a")
@login_required
def a():
    return jsonify([])


# ok: omega-auth-python-flask-ruta-sin-autenticacion
@app.route("/b")
@jwt_required()
def b():
    return jsonify([])


# ok: omega-auth-python-flask-ruta-sin-autenticacion
@app.route("/c", methods=["POST"])
@auth.login_required
def c():
    return jsonify([])


# ok: omega-auth-python-flask-ruta-sin-autenticacion
@app.errorhandler(404)
def no_encontrado(e):
    return jsonify({}), 404


# ok: omega-auth-python-flask-ruta-sin-autenticacion
@app.route("/login", methods=["GET", "POST"])
def login():
    return jsonify({})


# ok: omega-auth-python-flask-ruta-sin-autenticacion
@app.post("/register")
def register():
    return jsonify({})
