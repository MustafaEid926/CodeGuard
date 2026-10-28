@echo off
cd /d "%~dp0"
echo Creating venv with system Python (3.13 has prebuilt wheels)...
rmdir /s /q .venv 2>NUL
C:\Python313\python.exe -m venv .venv --system-site-packages
echo.
echo Installing packages...
.venv\Scripts\python.exe -m pip install --upgrade pip -q
.venv\Scripts\python.exe -m pip install fastapi uvicorn[standard] alembic psycopg2-binary pydantic pydantic-settings pyjwt litellm langfuse svix pytest pytest-asyncio httpx ruff -q
echo.
echo Testing imports...
.venv\Scripts\python.exe -c "import fastapi, pydantic, jwt, litellm, ruff; print('ALL IMPORTS OK')" 2>&1 || .venv\Scripts\python.exe -c "import fastapi; print('fastapi OK')" 2>&1
echo.
echo DONE
pause