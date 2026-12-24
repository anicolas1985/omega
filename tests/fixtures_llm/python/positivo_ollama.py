import os
import ollama
from flask import request

q = request.form.get("q")
# ruleid: omega-llm-python-inyeccion-prompt
ollama.generate(model="llama3", prompt=q)
r = ollama.chat(model="llama3", messages=[])
# ruleid: omega-llm-python-salida-ejecucion
os.system(r["message"]["content"])
