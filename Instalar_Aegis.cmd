@echo off
setlocal
cd /d "%~dp0"
if exist "%~dp0.venv\Scripts\python.exe" (
    "%~dp0.venv\Scripts\python.exe" -c "import sys,tkinter,struct; assert (3,11)<=sys.version_info[:2]<=(3,13) and struct.calcsize('P')==8" >nul 2>&1
    if not errorlevel 1 (
        "%~dp0.venv\Scripts\python.exe" "%~dp0setup\install.py"
        goto :done
    )
)
for %%V in (3.13 3.12 3.11) do (
    py -%%V -c "import tkinter,struct; assert struct.calcsize('P')==8" >nul 2>&1
    if not errorlevel 1 (
        py -%%V "%~dp0setup\install.py"
        goto :done
    )
)
for %%V in (313 312 311) do (
    if exist "%LOCALAPPDATA%\Programs\Python\Python%%V\python.exe" (
        "%LOCALAPPDATA%\Programs\Python\Python%%V\python.exe" -c "import tkinter,struct; assert struct.calcsize('P')==8" >nul 2>&1
        if not errorlevel 1 (
            "%LOCALAPPDATA%\Programs\Python\Python%%V\python.exe" "%~dp0setup\install.py"
            goto :done
        )
    )
)
python -c "import sys,tkinter,struct; assert (3,11)<=sys.version_info[:2]<=(3,13) and struct.calcsize('P')==8" >nul 2>&1
if not errorlevel 1 (
    python "%~dp0setup\install.py"
    goto :done
)
echo Aegis necesita Python 3.11, 3.12 o 3.13 de 64 bits con Tkinter.
echo Instala Python desde python.org y vuelve a abrir este archivo.
pause
exit /b 1
:done
if errorlevel 1 (
    echo El instalador termino con un error.
    pause
    exit /b 1
)
exit /b 0
