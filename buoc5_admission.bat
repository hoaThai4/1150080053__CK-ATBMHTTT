@echo off
chcp 65001 >nul
cd /d "%~dp0"
call "%~dp0bien_dich.bat" || exit /b 1
java -Dstdout.encoding=UTF-8 -cp out\classes dt059.Buoc5Admission %*
