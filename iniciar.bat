@echo off
rem Cartao Fidelidade Wallet - clique duas vezes para iniciar (Windows)
cd /d %~dp0
if not exist .venv (
  py -m venv .venv || python -m venv .venv
  .venv\Scripts\python -m pip install -r requirements.txt
)
.venv\Scripts\python -m scripts.iniciar
pause
