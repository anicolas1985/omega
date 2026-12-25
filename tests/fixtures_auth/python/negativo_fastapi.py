from typing import Annotated

from fastapi import APIRouter, Depends, Security
from fastapi.security import HTTPBearer, OAuth2PasswordBearer

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")
bearer = HTTPBearer()
router = APIRouter(prefix="/items")
CurrentUser = Annotated[dict, Depends(get_current_user)]


# ok: omega-auth-python-fastapi-ruta-sin-autenticacion
@router.get("/")
def listar(user=Depends(get_current_user)):
    return []


# ok: omega-auth-python-fastapi-ruta-sin-autenticacion
@router.post("/")
async def crear(item: dict, token: str = Depends(oauth2_scheme)):
    return item


# ok: omega-auth-python-fastapi-ruta-sin-autenticacion
@router.put("/{id}")
def editar(id: int, cred=Security(bearer)):
    return id


# ok: omega-auth-python-fastapi-ruta-sin-autenticacion
@router.delete("/{id}")
def borrar(id: int, user: CurrentUser):
    return id


# ok: omega-auth-python-fastapi-ruta-sin-autenticacion
@router.patch("/{id}")
def parchar(id: int, user: Annotated[dict, Depends(get_current_user)]):
    return id


# ok: omega-auth-python-fastapi-ruta-sin-autenticacion
@router.get("/x", dependencies=[Depends(verificar_token)])
def con_dependencias():
    return []


# ok: omega-auth-python-fastapi-ruta-sin-autenticacion
@router.post("/login/access-token")
def login(form: dict):
    return form


# ok: omega-auth-python-fastapi-ruta-sin-autenticacion
@router.get("/health-check/")
async def health_check() -> bool:
    return True
