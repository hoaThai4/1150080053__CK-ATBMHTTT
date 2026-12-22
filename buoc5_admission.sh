#!/bin/sh
set -e
cd "$(dirname "$0")"
mkdir -p out/classes results
javac -encoding UTF-8 -d out/classes src/dt059/*.java
java -Dstdout.encoding=UTF-8 -cp out/classes dt059.Buoc5Admission "$@" | tee results/log_buoc5_admission.txt
