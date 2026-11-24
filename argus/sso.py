"""Acceso delegado Entra ID a la API ARGUS, con una aplicación SPA y una audiencia propia."""
from functools import lru_cache
import os
import re
from urllib.parse import urlsplit

GUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")

def config():
    tenant = os.getenv("ARGUS_ENTRA_TENANT","")
    client = os.getenv("ARGUS_ENTRA_SPA_ID","")
    api = os.getenv("ARGUS_ENTRA_API_ID","")
    redirect = os.getenv("ARGUS_ENTRA_REDIRECT","")
    parts = urlsplit(redirect)
    if not all(GUID.fullmatch(x) for x in (tenant,client,api)) or parts.scheme!="https" or not parts.hostname or parts.username or parts.password or parts.query or parts.fragment or parts.path not in ("","/"):
        return None
    return dict(tenant=tenant,client=client,audience=api,scope="api://"+api+"/access_as_user",redirect=redirect)

@lru_cache(maxsize=4)
def keys(tenant):
    import jwt
    return jwt.PyJWKClient("https://login.microsoftonline.com/"+tenant+"/discovery/v2.0/keys", timeout=5)

def identity(token):
    cfg=config()
    if not cfg or token.count(".") != 2 or len(token)>16384:
        return None
    import jwt
    try:
        jwk=keys(cfg["tenant"]).get_signing_key_from_jwt(token)
        claims=jwt.decode(token,jwk.key,algorithms=["RS256"],audience=cfg["audience"],
            issuer="https://login.microsoftonline.com/"+cfg["tenant"]+"/v2.0",
            options={"require":["exp","iat","nbf","oid","tid","azp","scp"]})
        if claims["tid"]!=cfg["tenant"] or claims["azp"]!=cfg["client"] or "access_as_user" not in claims["scp"].split():
            return None
        roles=claims.get("roles",[])
        if not isinstance(roles,list):
            return None
        for role in ("admin","viewer"):
            if "Argus."+role.capitalize() in roles:
                return role,claims["oid"]
    except (jwt.PyJWTError,TypeError,ValueError,AttributeError):
        return None
    return None
