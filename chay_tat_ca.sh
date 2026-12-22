#!/bin/sh
set -e
cd "$(dirname "$0")"
for b in buoc1_du_lieu buoc2_tai_lap buoc3_luat_java buoc4_mo_hinh_gop buoc5_admission buoc6_ket_qua buoc7_demo kiem_thu; do ./$b.sh; done
