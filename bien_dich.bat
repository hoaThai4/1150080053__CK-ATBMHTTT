@echo off
chcp 65001 >nul
cd /d "%~dp0"
if not exist out\classes mkdir out\classes
javac -encoding UTF-8 -d out\classes src\dt059\*.java || exit /b 1
