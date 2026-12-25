import boto3
import ollama

s3 = boto3.client("s3")
# ok: omega-llm-python-inventario
s3.converse_no_existe = 1
# ok: omega-llm-python-inventario
ollama.list()
# ok: omega-llm-python-inventario
ollama.pull("llama3")
