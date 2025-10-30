#!/bin/bash

for bandwidth in 10 50 100 500
do
    python3 throttle.py -i ens5 -b $bandwidth
    for repeat in 1 2 3
    do
    	echo $1
	echo $bandwidth
    	bin/test_general_zk $1 12345 10 1024 16 16
    	sleep 3
    done
done
