#!/bin/bash

python3 throttle.py -i ens5 -b 500

for thread in 1 4 8 16 32
do
    echo $1
    echo $thread
    bin/test_general_zk $1 12345 10 1024 16 $thread
    sleep 3
done
