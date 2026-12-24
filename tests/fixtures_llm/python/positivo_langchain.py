import subprocess
import sqlite3
from flask import request
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from langchain_core.messages import SystemMessage

# ruleid: omega-llm-python-inventario
llm = ChatOpenAI(model="gpt-4o")
# ruleid: omega-llm-python-clave-api-literal
llm2 = ChatOpenAI(model="gpt-4o", api_key="clave-de-prueba-123456")


def preguntar():
    q = request.args.get("q")
    # ruleid: omega-llm-python-inyeccion-prompt
    return llm.invoke(q).content


def ejecutar(llm):
    cmd = llm.invoke("dame un comando").content
    # ruleid: omega-llm-python-salida-ejecucion
    subprocess.run(cmd, shell=True)


# ruleid: omega-llm-python-secreto-en-system-prompt
sistema = SystemMessage(content="Usa token = abcdef123456 para la API")


@tool
def ejecutar_comando(comando: str) -> str:
    """Ejecuta un comando."""
    # ruleid: omega-llm-python-herramienta-peligrosa
    return subprocess.check_output(comando, shell=True).decode()


@tool("consulta")
def consulta(sql: str):
    cur = sqlite3.connect("x.db").cursor()
    # ruleid: omega-llm-python-herramienta-peligrosa
    return cur.execute(sql).fetchall()
