#!/bin/bash
cd /tmp/redprof
for SET in 003-10mb; do
 ./push.sh $SET fixnone 1
 REDACT_NORESIDUE=1 ./push.sh $SET fixnores 1
 REDACT_MEMO=1 ./push.sh $SET fixmemo 1
 REDACT_MEMO=1 REDACT_NORESIDUE=1 ./push.sh $SET fixboth 1
 REDACT_MEMO=2 ./push.sh $SET fixcache 1
 REDACT_MEMO=2 REDACT_NORESIDUE=1 ./push.sh $SET fixcachenores 1
done
for SET in 001-9kb-e2e 002-1mb 003-10mb; do ./push.sh $SET rmain 1; done
REDACT_MEMO=1 REDACT_NORESIDUE=1 ./push.sh 004-100mb fixboth 1
REDACT_MEMO=2 REDACT_NORESIDUE=1 ./push.sh 004-100mb fixcachenores 1
./push.sh 004-100mb rmain 1
