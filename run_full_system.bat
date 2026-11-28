@echo off
title FedMalShield - Complete System Launcher
echo ===============================================================================
echo Starting Complete FedMalShield System
echo Backend:  http://127.0.0.1:8000 (API & Standalone Dashboard)
echo Frontend: http://localhost:5173 (React Vite Dev Server)
echo ===============================================================================
start "FedMalShield Backend" cmd /c "%~dp0run_backend.bat"
timeout /t 3 /nobreak >nul
start "FedMalShield Frontend" cmd /c "%~dp0run_frontend.bat"
timeout /t 2 /nobreak >nul
start http://localhost:5173
echo Both servers successfully launched.
