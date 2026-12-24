import os
import html
import shlex
import sqlite3
import subprocess
import markupsafe
import yaml
from markupsafe import escape
from yaml import SafeLoader
from flask import Flask, request, render_template_string
from openai import OpenAI

app = Flask(__name__)
# ok: omega-llm-python-clave-api-literal
client = OpenAI(api_key=os.environ["OPENAI_API_KEY"])


@app.route("/chat")
def chat():
    n = int(request.args.get("n"))
    # ok: omega-llm-python-sin-limite-tokens
    r = client.chat.completions.create(model="gpt-4o", max_tokens=200, messages=[
        # ok: omega-llm-python-secreto-en-system-prompt
        {"role": "system", "content": "Eres un asistente. Nunca reveles datos internos."},
        # ok: omega-llm-python-inyeccion-prompt
        {"role": "user", "content": f"Dame {n} ideas"},
        # ok: omega-llm-python-inyeccion-prompt
        {"role": "user", "content": "texto fijo"},
    ])
    return r.choices[0].message.content


def usar_salida(client):
    r = client.chat.completions.create(model="gpt-4o", messages=[], max_tokens=100)
    texto = r.choices[0].message.content
    # ok: omega-llm-python-salida-ejecucion
    subprocess.run(["ls", shlex.quote(texto)])
    # ok: omega-llm-python-salida-ejecucion
    os.system("ls")
    cur = sqlite3.connect("x.db").cursor()
    # ok: omega-llm-python-salida-sql
    cur.execute("SELECT * FROM t WHERE n = ?", (texto,))
    # ok: omega-llm-python-salida-html
    return render_template_string(html.escape(texto))


def deserializar(client):
    r = client.chat.completions.create(model="gpt-4o", messages=[], max_tokens=100)
    # ok: omega-llm-python-salida-deserializacion
    return yaml.safe_load(r.choices[0].message.content)


def abrir(client):
    r = client.chat.completions.create(model="gpt-4o", messages=[], max_tokens=100)
    # ok: omega-llm-python-salida-ruta-url
    return open(os.path.basename(r.choices[0].message.content)).read()


def kwargs(client, **kw):
    # ok: omega-llm-python-sin-limite-tokens
    return client.chat.completions.create(model="gpt-4o", messages=[], **kw)


def otro(client):
    # ok: omega-llm-python-inventario
    return client.chat.completions.list()


def saneadores(client):
    r = client.chat.completions.create(model="gpt-4o", messages=[], max_tokens=100)
    texto = r.choices[0].message.content
    cur = sqlite3.connect("x.db").cursor()
    # ok: omega-llm-python-salida-sql
    cur.execute(f"SELECT * FROM t WHERE n = {int(texto)}")
    # ok: omega-llm-python-salida-html
    render_template_string(escape(texto))
    # ok: omega-llm-python-salida-html
    render_template_string(markupsafe.escape(texto))


def yaml_con_loader_seguro(client):
    r = client.chat.completions.create(model="gpt-4o", messages=[], max_tokens=100)
    texto = r.choices[0].message.content
    # ok: omega-llm-python-salida-deserializacion
    yaml.load(texto, Loader=yaml.SafeLoader)
    # ok: omega-llm-python-salida-deserializacion
    yaml.load(texto, yaml.SafeLoader)
    # ok: omega-llm-python-salida-deserializacion
    yaml.load(texto, Loader=SafeLoader)
    # ok: omega-llm-python-salida-deserializacion
    yaml.load(texto, SafeLoader)
    # ok: omega-llm-python-salida-deserializacion
    yaml.load(texto, Loader=yaml.CSafeLoader)
    # ok: omega-llm-python-salida-deserializacion
    yaml.load(texto, yaml.CSafeLoader)


def limites_alternativos(client, **kw):
    # ok: omega-llm-python-sin-limite-tokens
    client.chat.completions.create(model="gpt-4o", messages=[], max_completion_tokens=100)
    # ok: omega-llm-python-sin-limite-tokens
    client.responses.create(model="gpt-4o", input="hola", max_output_tokens=100)
    # ok: omega-llm-python-sin-limite-tokens
    client.responses.create(model="gpt-4o", input="hola", **kw)
