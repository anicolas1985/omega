"""Prepare pinned NuGet archives without running MSBuild on the networked stage."""
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess
import urllib.request
import xml.etree.ElementTree as ET

MAX_FEED = 256 * 1024 * 1024
MAX_LOCK = 2 * 1024 * 1024
SKIP = {".git", "bin", "obj", "node_modules"}
PACKAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
VERSION = re.compile(r"[0-9][A-Za-z0-9.+-]{0,99}")


def files(repo, name):
    for path in sorted(repo.rglob(name)):
        if path.is_file() and not path.is_symlink() and not SKIP.intersection(path.relative_to(repo).parts):
            yield path


def web_project(repo):
    projects = []
    for path in files(repo, "*.csproj"):
        if path.stat().st_size > MAX_LOCK:
            continue
        try:
            root = ET.fromstring(path.read_bytes())
        except ET.ParseError:
            continue
        if root.get("Sdk") == "Microsoft.NET.Sdk.Web":
            projects.append(path.relative_to(repo))
    return projects[0] if len(projects) == 1 else None


def locked_packages(repo):
    packages = {}
    for lock in files(repo, "packages.lock.json"):
        if lock.stat().st_size > MAX_LOCK:
            raise ValueError("lock NuGet demasiado grande")
        for group in json.loads(lock.read_bytes())["dependencies"].values():
            for name, spec in group.items():
                if spec.get("type") == "Project":
                    continue
                version = spec["resolved"]
                digest = base64.b64decode(spec["contentHash"], validate=True)
                if not PACKAGE.fullmatch(name) or not VERSION.fullmatch(version) or len(digest) != 64:
                    raise ValueError("lock NuGet inválido")
                key = (name.lower(), version.lower())
                if key in packages and packages[key] != digest:
                    raise ValueError("hashes NuGet incompatibles")
                packages[key] = digest
                if len(packages) > 500:
                    raise ValueError("demasiados paquetes NuGet")
    return packages


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def download_feed(repo, feed):
    """Only GET known flat-container URLs and validate each archive against packages.lock.json."""
    packages = locked_packages(repo)
    feed.mkdir(parents=True, exist_ok=True)
    opener = urllib.request.build_opener(NoRedirect())
    total = 0
    for (name, version), expected in packages.items():
        filename = f"{name}.{version}.nupkg"
        url = f"https://api.nuget.org/v3-flatcontainer/{name}/{version}/{filename}"
        path = feed / filename
        digest = hashlib.sha512()
        with opener.open(url, timeout=30) as source, path.open("wb") as output:
            while block := source.read(1024 * 1024):
                total += len(block)
                if total > MAX_FEED:
                    raise ValueError("feed NuGet supera 256 MiB")
                digest.update(block)
                output.write(block)
        if digest.digest() != expected:
            raise ValueError("hash de paquete NuGet inválido")


def prepare_run(app, project, deps, port, env):
    """Restore only from the shared offline feed and start the project in the sealed scan stage."""
    feed = deps / "nuget-feed"
    if not feed.is_dir():
        feed = Path("/tmp/omega-nuget-empty")
        feed.mkdir(exist_ok=True)
    config = Path("/tmp/omega-dast-nuget.config")
    # Explicit local source; repository NuGet.config and audit endpoints cannot change this source.
    config.write_text("<configuration><packageSources><clear /></packageSources></configuration>")
    env.update(ASPNETCORE_URLS=f"http://127.0.0.1:{port}", DOTNET_CLI_HOME="/tmp",
               DOTNET_CLI_TELEMETRY_OPTOUT="1", DOTNET_NOLOGO="1",
               NUGET_PACKAGES="/tmp/omega-nuget-packages")
    args = ["dotnet", "restore", str(project), "--configfile", str(config),
            "--source", str(feed), "-p:NuGetAudit=false", "-p:UseAppHost=false"]
    if any(files(app, "packages.lock.json")):
        args.append("--locked-mode")
    completed = subprocess.run(args, cwd=app, env=env, stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=240)
    if completed.returncode:
        raise RuntimeError("restauración .NET offline fallida; requiere paquetes fijados disponibles y SDK compatible")
    return ["dotnet", "run", "--project", str(project), "--no-restore", "--no-launch-profile", "-p:UseAppHost=false"]
