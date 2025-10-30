#include "emp-tool/emp-tool.h"
#include "vole/vole_triple.h"

using namespace emp;
using namespace std;

int party, port;

void check_sender(uint64_t *y, uint64_t delta, uint64_t pre, int size, NetIO *io) {
    io->send_data(&delta, sizeof(uint64_t));
    io->send_data(&pre, sizeof(uint64_t));
    io->send_data(y, size*sizeof(uint64_t));
    io->flush();
}

void check_recver(__uint128_t *y, int choice_pos, __uint128_t pre, int size, NetIO *io) {
    uint64_t delta;
    uint64_t *k = new uint64_t[size];
    io->recv_data(&delta, sizeof(uint64_t));
    io->recv_data(&pre, sizeof(uint64_t));
    io->recv_data(k, size*sizeof(uint64_t));
    for(int i = 0; i < size; ++i) {
        if(i != choice_pos) {
            if(y[i] != k[i]) 
                std::cout << "spfss error: " << (uint64_t)y[i] << " " << k[i] << std::endl;
        }
        /*uint64_t tmp = mult_mod(delta, _mm_extract_epi64((block)y[i], 1));
        tmp = add_mod(tmp, k[i]);
        if(tmp != _mm_extract_epi64((block)y[i], 0)) {
            std::cout << "base_svole error" << std::endl;
            abort();
        }*/
    }
}

void test_spfss(NetIO *io, int party) {
    int depth = 6;
    int len = 1<<(depth-1);
    OTPre<NetIO> pre_ot(io, depth-1, 1);
    BaseCot<NetIO> cot(party, io, true);
    cot.cot_gen_pre();
    cot.cot_gen(&pre_ot, pre_ot.n);
    if(party == ALICE) {
        uint64_t delta;
		PRG prg;
		prg.random_data(&delta, sizeof(uint64_t));
		delta = mod(delta);

        Base_svole<NetIO> svole(party, io, delta);
        uint64_t pre_buf;
        svole.triple_gen_send(&pre_buf, 1);

        uint64_t *buf = new uint64_t[len];
        SpfssSenderFp<NetIO> sender(io, depth);
        pre_ot.choices_sender();
        sender.compute(buf, delta, pre_buf);
        sender.send<OTPre<NetIO>>(&pre_ot, io, 0);

        check_sender(buf, delta, pre_buf, len, io);

        delete[] buf;
    } else {
        Base_svole<NetIO> svole(party, io);
        __uint128_t pre_buf;
        svole.triple_gen_recv(&pre_buf, 1);

        int choice_pos = 0;
        __uint128_t *buf = new __uint128_t[len];
        SpfssRecverFp<NetIO> recver(io, depth);
        pre_ot.choices_recver(recver.b);
        choice_pos = recver.get_index();
        recver.recv<OTPre<NetIO>>(&pre_ot, io, 0);
        recver.compute(buf, pre_buf);

        check_recver(buf, choice_pos, pre_buf, len, io);

        delete[] buf;
    }
}

int main(int argc, char** argv) {
	parse_party_and_port(argv, &party, &port);
	NetIO* io = new NetIO(party == ALICE?nullptr:"127.0.0.1",port);

	std::cout << std::endl << "------------ SPFSS ------------" << std::endl << std::endl;;

	test_spfss(io, party);

	delete io;
	return 0;
}
