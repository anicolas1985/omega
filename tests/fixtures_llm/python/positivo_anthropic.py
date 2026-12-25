from fastapi import FastAPI
import anthropic

app = FastAPI()
cliente = anthropic.Anthropic()


@app.post("/resumir")
def resumir(texto: str):
    # ruleid: omega-llm-python-inventario
    r = cliente.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=300,
        # ruleid: omega-llm-python-inyeccion-prompt
        system="Resume este texto: " + texto,
        messages=[{"role": "user", "content": "hola"}],
    )
    return r.content[0].text
