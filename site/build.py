"""Copy what the browser demo needs into site/ so it can be served as static files.

usage: python site/build.py

Writes site/py/zipcert/*.py (from src/) and site/py/manifest.json.
"""
import json
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


pkg = HERE / "py" / "zipcert"
if pkg.exists():
    shutil.rmtree(pkg)
pkg.mkdir(parents=True)
for f in sorted((ROOT / "src" / "zipcert").glob("*.py")):
    shutil.copy2(f, pkg / f.name)

files = ["demo_api.py"] + ["zipcert/" + f.name for f in sorted(pkg.glob("*.py"))]
(HERE / "py" / "manifest.json").write_text(json.dumps({"files": files}, indent=1), encoding="utf-8")

print("copied", len(files), "python files")
