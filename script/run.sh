#!/bin/bash

for log_batch in $(seq 4 1 12)
do
    echo $party
    echo $log_batch
    bin/test_zk_protocol $1 12345 $log_batch $2
    sleep 3
done
