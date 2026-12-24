import os
import subprocess
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI

# ok: omega-llm-python-clave-api-literal
llm = ChatOpenAI(model="gpt-4o", api_key=os.environ["OPENAI_API_KEY"])


@tool
def hora() -> str:
    """Devuelve la hora."""
    # ok: omega-llm-python-herramienta-peligrosa
    return subprocess.check_output(["date"]).decode()


@tool
def leer_manual() -> str:
    # ok: omega-llm-python-herramienta-peligrosa
    return open("manual.txt").read()


def no_es_herramienta(comando):
    # ok: omega-llm-python-herramienta-peligrosa
    return subprocess.check_output(comando, shell=True)

# Placeholder de modelos locales: no es una clave real.
# ok: omega-llm-python-clave-api-literal
llm_local = ChatOpenAI(model="llama3", base_url="http://localhost:11434/v1", api_key="fake-key")
