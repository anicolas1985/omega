from fastapi import FastAPI
import anthropic

app = FastAPI()
cliente = anthropic.Anthropic()


@app.post("/resumir")
def resumir(texto: str):
    r = cliente.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=300,
        # ok: omega-llm-python-inyeccion-prompt
        system="Resume el texto del usuario.",
        messages=[{"role": "user", "content": "hola"}],
    )
    return r.content[0].text


def sin_modelo(cliente):
    # ok: omega-llm-python-inventario
    return cliente.models.list()
