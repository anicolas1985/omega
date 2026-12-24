import json
import boto3
import ollama
import google.generativeai as genai

bedrock = boto3.client("bedrock-runtime")
# ruleid: omega-llm-python-inventario
r = bedrock.invoke_model(modelId="anthropic.claude-3", body=json.dumps({}))
# ruleid: omega-llm-python-inventario
r2 = bedrock.converse(modelId="anthropic.claude-3", messages=[])
# ruleid: omega-llm-python-inventario
r3 = ollama.chat(model="llama3", messages=[])
# ruleid: omega-llm-python-inventario
r4 = ollama.generate(model="llama3", prompt="hola")
# ruleid: omega-llm-python-clave-api-literal
genai.configure(api_key="clave-de-prueba-123456")
modelo = genai.GenerativeModel("gemini-1.5-pro")
# ruleid: omega-llm-python-inventario
r5 = modelo.generate_content("hola")
