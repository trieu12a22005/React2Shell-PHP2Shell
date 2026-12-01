@echo off
REM run.cmd - wrapper de chay duoc tu cmd.exe (va ca double-click).
REM Trong cmd.exe, .ps1 KHONG chay truc tiep duoc: phai goi qua powershell.
setlocal
cd /d "%~dp0"

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1" %*
if errorlevel 1 (
  echo.
  echo [loi] run.ps1 tra ve ma loi. Xem thong bao phia tren.
  pause
)
endlocal
