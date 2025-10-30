#include "emp-tool/emp-tool.h"
#include "vole/lpn.h"
#include "vole/base_svole.h"

using namespace emp;
using namespace std;

int party, port;

void check_triple(NetIO *io, uint64_t x, uint64_t* y, int size) {
    io->send_data(&x, sizeof(uint64_t));
    io->send_data(y, size*sizeof(__uint128_t));
}

void check_triple(NetIO *io, __uint128_t* y, int size) {
    uint64_t delta;
    uint64_t *k = new uint64_t[size];
    io->recv_data(&delta, sizeof(uint64_t));
    io->recv_data(k, size*sizeof(uint64_t));
    for(int i = 0; i < size; ++i) {
        uint64_t tmp = mult_mod(delta, _mm_extract_epi64((block)y[i], 1));
        tmp = add_mod(tmp, k[i]);
        if(tmp != _mm_extract_epi64((block)y[i], 0)) {
            std::cout << "LPN error" << std::endl;
            abort();
        }
    }
}
void test_lpn(NetIO *io, int party) {
	Base_svole<NetIO> *svole;

	// ALICE generate delta
	PRG prg;
	uint64_t Delta;
	prg.random_data(&Delta, sizeof(uint64_t));
	Delta = mod(Delta);

	//test cases reduced for github action
	int test_n = 1016832/2;
	int test_k = 158000/10;
	uint64_t *mac1_a = new uint64_t[test_n];
	uint64_t *mac2_a = new uint64_t[test_k];
	__uint128_t *mac1_b = new __uint128_t[test_n];
	__uint128_t *mac2_b = new __uint128_t[test_k];

	if(party == ALICE) {
		svole = new Base_svole<NetIO>(party, io, Delta);
		svole->triple_gen_send(mac1_a, test_n);
		svole->triple_gen_send(mac2_a, test_k);
	} else {
		svole = new Base_svole<NetIO>(party, io);
		svole->triple_gen_recv(mac1_b, test_n);
		svole->triple_gen_recv(mac2_b, test_k);
	}

	ThreadPool pool(1);
	LpnFp<10> lpn(test_n, test_k, &pool, pool.size());
	auto start = clock_start();
	if(party == ALICE) {
		lpn.compute_send(mac1_a, mac2_a);
		check_triple(io, Delta, mac1_a, test_n);
	} else {
		lpn.compute_recv(mac1_b, mac2_b);	
		check_triple(io, mac1_b, test_n);
	}
	std::cout << "LPN: " << time_from(start)*1000.0/test_n << " ns per entry" << std::endl;

	delete[] mac1_a;
	delete[] mac2_a;
	delete[] mac1_b;
	delete[] mac2_b;
}

int main(int argc, char** argv) {
	parse_party_and_port(argv, &party, &port);
	NetIO *io = new NetIO(party == ALICE?nullptr:"127.0.0.1",port);

	std::cout << std::endl << "------------ LPN ------------" << std::endl << std::endl;;

	test_lpn(io, party);

	delete io;
	return 0;
}
