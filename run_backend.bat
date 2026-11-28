@echo off
title FedMalShield - FastAPI Backend Server
echo ===============================================================================
echo Starting Ransomware Detection & Federated Learning Backend Server...
echo API Base URL: http://127.0.0.1:8000
echo Swagger UI:   http://127.0.0.1:8000/docs
echo ===============================================================================
cd /d "%~dp0\backend"
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
pause
