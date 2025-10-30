#include "vole/base_svole.h"
#include "emp-tool/emp-tool.h"

using namespace emp;
using namespace std;

int party, port;

void check_triple(NetIO *io, uint64_t x, uint64_t* y, int size) {
    io->send_data(&x, sizeof(uint64_t));
    io->send_data(y, size*sizeof(uint64_t));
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
            std::cout << "base_svole error" << std::endl;
            abort();
        }
    }
}

void test_base_svole(NetIO *io, int party) {
	int test_n = 4096;

	Base_svole<NetIO> *svole;

	uint64_t Delta;
	if(party == ALICE) {
	    uint64_t *mac = new uint64_t[test_n];
		PRG prg;
		prg.random_data(&Delta, sizeof(uint64_t));
		Delta = mod(Delta);

		svole = new Base_svole<NetIO>(party, io, Delta);


		svole->triple_gen_send(mac, test_n);
		check_triple(io, Delta, mac, test_n);

        for(int i = 0; i < 10; ++i) {
            svole->triple_gen_send(mac, test_n);
            check_triple(io, Delta, mac, test_n);
        }

	    delete[] mac;
	} else {
	    __uint128_t *mac = new __uint128_t[test_n];
		svole = new Base_svole<NetIO>(party, io);

	    auto start = clock_start();
		svole->triple_gen_recv(mac, test_n);
		std::cout << "base svole: " << time_from(start)*1000/test_n << " ns per entry" << std::endl;
		check_triple(io, mac, test_n);

        for(int i = 0; i < 10; ++i) {
            start = clock_start();
            svole->triple_gen_recv(mac, test_n);
            std::cout << "base svole: " << time_from(start)*1000/test_n << " ns per entry" << std::endl;
            check_triple(io, mac, test_n);
        }

	    std::cout << "pass check" << std::endl;

	    delete[] mac;
	}
}

int main(int argc, char** argv) {
	parse_party_and_port(argv, &party, &port);
	NetIO *io = new NetIO(party == ALICE?nullptr:"127.0.0.1",port);

	std::cout << std::endl << "------------ BASE SVOLE ------------" << std::endl << std::endl;;

	test_base_svole(io, party);

	delete io;
	return 0;
}
