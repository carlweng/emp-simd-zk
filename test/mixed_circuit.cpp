#include "emp-tool/emp-tool.h"
#include "vole/vole.h"
#include "batch-zk/batch-zk.h"
#include "test/test.h"

int party, port;
int threads = 4;

void test_protocol_minimal(NetIO **ios) {
    int B = 16;

    setup_batch_zk_arith(party, B, threads, ios);

    bool *input_raw = new bool[3*B];
    rand_bool_element(input_raw, 2*B);
    for(int i = 0; i < B; ++i)
        input_raw[i+2*B] = i%2;

    BitFps a(input_raw, ALICE);
    BitFps b(input_raw+B, ALICE);
    BitFps e(input_raw+2*B, PUBLIC);

    finish_input_wire_commitment<NetIO>(party);

    BitFps c = a ^ b;
    BitFps d = c & b;
    BitFps f = d & e;

    finish_mult_gate_commitment<NetIO>(party);

    bool *out_wire_val = new bool[B];
    std::cout << "check input mac/pec..." << std::flush;
    a.reveal(out_wire_val);
    b.reveal(out_wire_val);
    std::cout << "correct" << std::endl;
    std::cout << "check multiplication mac/pec..." << std::flush;
    d.reveal(out_wire_val);
    f.reveal(out_wire_val);
    std::cout << "correct" << std::endl;
    delete[] out_wire_val;

    final_batch_zk_arith<NetIO>(party);

    delete[] input_raw;
}

int main(int argc, char **argv) {
    parse_party_and_port(argv, &party, &port);
    NetIO **ios = new NetIO*[threads];
	for(int i = 0; i < threads; ++i)
		ios[i] = new NetIO(party == ALICE?nullptr:"127.0.0.1",port+i);

    test_protocol_minimal(ios);

    for(int i = 0; i < threads; ++i)
        delete ios[i];
    delete[] ios;

    return 0;
}
