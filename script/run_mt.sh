python3 throttle.py -i ens5 -b 1000

for i in 1 2 4 8 16
do
	echo $i
	bin/test_zk_protocol $1 12345 9 $i
	sleep 3
done
