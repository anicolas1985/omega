import os
import pickle
import subprocess
import sqlite3
from flask import Flask, request, render_template_string
from openai import OpenAI

app = Flask(__name__)
client = OpenAI(
    # ruleid: omega-llm-python-clave-api-literal
    api_key="clave-de-prueba-123456",
)


@app.route("/chat")
def chat():
    pregunta = request.args.get("q")
    # ruleid: omega-llm-python-inventario
    # ruleid: omega-llm-python-sin-limite-tokens
    r = client.chat.completions.create(
        model="gpt-4o",
        messages=[
            # ruleid: omega-llm-python-secreto-en-system-prompt
            {"role": "system", "content": "Eres un asistente. password: Hunter2abc"},
            # ruleid: omega-llm-python-inyeccion-prompt
            {"role": "user", "content": f"Responde: {pregunta}"},
        ],
    )
    return r.choices[0].message.content


def usar_salida(client):
    r = client.chat.completions.create(model="gpt-4o", messages=[], max_tokens=100)
    texto = r.choices[0].message.content
    # ruleid: omega-llm-python-salida-ejecucion
    os.system(texto)
    # ruleid: omega-llm-python-salida-ejecucion
    eval(texto)
    # ruleid: omega-llm-python-salida-ejecucion
    subprocess.run(texto, shell=True)
    cur = sqlite3.connect("x.db").cursor()
    # ruleid: omega-llm-python-salida-sql
    cur.execute("SELECT * FROM t WHERE n = '" + texto + "'")
    # ruleid: omega-llm-python-salida-html
    return render_template_string(texto)


def deserializar(client):
    r = client.chat.completions.create(model="gpt-4o", messages=[], max_tokens=100)
    # ruleid: omega-llm-python-salida-deserializacion
    return pickle.loads(r.choices[0].message.content)


def abrir(client):
    r = client.chat.completions.create(model="gpt-4o", messages=[], max_tokens=100)
    ruta = r.choices[0].message.content
    # ruleid: omega-llm-python-salida-ruta-url
    return open(ruta).read()


def respuestas(client):
    # ruleid: omega-llm-python-sin-limite-tokens
    return client.responses.create(model="gpt-4o", input="hola")
