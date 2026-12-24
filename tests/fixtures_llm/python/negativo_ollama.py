import os
import ollama
from flask import request

n = int(request.form.get("n"))
# ok: omega-llm-python-inyeccion-prompt
ollama.generate(model="llama3", prompt=f"cuenta hasta {n}")
r = ollama.chat(model="llama3", messages=[])
# ok: omega-llm-python-salida-ejecucion
print(r["message"]["content"])
