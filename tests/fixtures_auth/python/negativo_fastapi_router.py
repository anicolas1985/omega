from fastapi import APIRouter, Depends

router = APIRouter(prefix="/privado", dependencies=[Depends(get_current_user)])


# ok: omega-auth-python-fastapi-ruta-sin-autenticacion
@router.get("/")
def listar():
    return []
