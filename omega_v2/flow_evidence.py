"""Relaciones estáticas de Python: llamadas HTTP literales y nombres de campos."""
import ast
from urllib.parse import urlsplit

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def destinations(source, path):
    try:
        tree = ast.parse(source)
    except (ValueError, SyntaxError, RecursionError):
        return []
    libraries = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.name in ("requests", "httpx"):
                    libraries[alias.asname or alias.name] = alias.name
    rows = []
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute):
            continue
        obj = call.func.value
        if not isinstance(obj, ast.Name) or obj.id not in libraries or call.func.attr not in HTTP_METHODS:
            continue
        url = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "url"), None)
        if not isinstance(url, ast.Constant) or not isinstance(url.value, str):
            continue
        try:
            parsed = urlsplit(url.value)
            host = parsed.hostname
        except ValueError:
            continue
        if not host or parsed.scheme not in ("http", "https"):
            continue
        keys = set()
        for keyword in call.keywords:
            if keyword.arg in ("json","data","params") and isinstance(keyword.value, ast.Dict):
                keys.update(key.value for key in keyword.value.keys if isinstance(key, ast.Constant)
                            and isinstance(key.value,str) and key.value.isidentifier() and len(key.value)<=64)
        rows.append({"host":host[:253],"method":call.func.attr.upper(),"file":path,"line":call.lineno,
                     "fields":sorted(keys),"library":libraries[obj.id]})
    return rows


def browser_destinations(source, path):
    """Reconoce fetch con URL literal; no recupera cuerpos ni parámetros."""
    import re
    pattern = r"""\bfetch\s*\(\s*(["'])(https?://[^"'\s]+)\1"""
    rows = []
    for number, line in enumerate(source.splitlines(), 1):
        for match in re.finditer(pattern, line):
            try:
                host = urlsplit(match.group(2)).hostname
            except ValueError:
                continue
            if host:
                rows.append({"host":host[:253],"method":"fetch","file":path,"line":number,
                             "fields":[],"library":"Fetch API"})
    return rows
