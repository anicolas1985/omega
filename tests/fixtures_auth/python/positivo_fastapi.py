from fastapi import APIRouter, Depends

router = APIRouter(prefix="/items")


# ruleid: omega-auth-python-fastapi-ruta-sin-autenticacion
@router.get("/")
def listar():
    return []


# ruleid: omega-auth-python-fastapi-ruta-sin-autenticacion
@router.post("/", status_code=201)
async def crear(item: dict, db=Depends(get_db)):
    return item
