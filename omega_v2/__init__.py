"""Puente de compatibilidad: redirige los módulos ejecutables de `omega_v2` a `omega`.

Existe solo para que los manifiestos que aún invocan `python3 -m omega_v2.api` (y `.worker`,
`.transfer`) sigan funcionando con la imagen nueva. Se elimina junto con el cambio de manifiestos.
"""
