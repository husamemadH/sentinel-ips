"""Produce TypeScript DTOs offline from the actual FastAPI schema."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from sentinel.config import BASE
from sentinel.web import create_app


def generate(check: bool):
    frontend = BASE / "frontend"
    dest = frontend / "src/generated.d.ts"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        schema = create_app(path / "unused", "").openapi()
        file = path / "api.json"
        file.write_text(json.dumps(schema, sort_keys=True))
        result = path / "api.d.ts"
        subprocess.run(
            [
                str(frontend / "node_modules/.bin/openapi-typescript"),
                str(file),
                "-o",
                str(result),
            ],
            cwd=frontend,
            check=True,
        )
        if check:
            if not dest.exists() or result.read_bytes() != dest.read_bytes():
                raise SystemExit("API drift: run make contract")
        else:
            dest.write_bytes(result.read_bytes())


if __name__ == "__main__":
    generate("--check" in sys.argv)
