@echo off
chcp 65001 >nul
cd /d "%~dp0"
for %%b in (buoc1_du_lieu buoc2_tai_lap buoc3_luat_java buoc4_mo_hinh_gop buoc5_admission buoc6_ket_qua buoc7_demo kiem_thu) do (
  call "%~dp0%%b.bat" || exit /b 1
)
