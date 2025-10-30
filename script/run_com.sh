for i in 10 25 50 100 500 1000 5000
do
	echo $i
	python3 throttle.py -i ens5 -b $i
	bin/test_zk_protocol $1 12345 9 4
	sleep 3
done
