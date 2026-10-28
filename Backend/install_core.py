import subprocess
import sys

packages = [
    "fastapi",
    "uvicorn[standard]",
    "sqlalchemy",
    "alembic",
    "psycopg2-binary",
    "pydantic",
    "pydantic-settings",
    "pyjwt",
    "litellm",
    "langfuse",
    "svix",
    "pytest",
    "pytest-asyncio",
    "httpx",
    "ruff",
    "pgvector",
]

for pkg in packages:
    print(f"Installing {pkg}...")
    result = subprocess.run([sys.executable, '-m', 'pip', 'install', pkg], capture_output=True, text=True)
    if result.returncode != 0:
        print(f"  FAILED: {result.stderr}")
    else:
        print(f"  OK")
print("Done!")