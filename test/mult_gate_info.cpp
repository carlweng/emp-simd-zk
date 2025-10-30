#include "vole/vole.h"
#include "batch-zk/utility.h"
#include "batch-zk/mult_gate_info.h"

int party, port;

int main(int argc, char **argv) {
    parse_party_and_port(argv, &party, &port);
    int degree = 16;
    block seed;
    PRG prg;
    prg.random_block(&seed, 1);

    MultGateInfo info(party, degree, 1);
    return 0;
}
