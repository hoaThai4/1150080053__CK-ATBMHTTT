#!/bin/sh
set -e
cd "$(dirname "$0")"
mkdir -p out/classes results
javac -encoding UTF-8 -d out/classes src/dt059/*.java
java -Dstdout.encoding=UTF-8 -cp out/classes dt059.Buoc4MoHinhGop "$@" | tee results/log_buoc4_mo_hinh_gop.txt
