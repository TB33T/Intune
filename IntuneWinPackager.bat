@echo off
rem Double-click launcher for IntuneWinPackager.ps1 (keep both files in the same folder)
powershell.exe -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%~dp0IntuneWinPackager.ps1" %*
