#include "emp-tool/emp-tool.h"
#include "vole/vole.h"

void rand_field_element(uint64_t *data, int num) {
    PRG prg;
    prg.random_data(data, num*sizeof(uint64_t));
    for(int i = 0; i < num; ++i)
        data[i] = mod(data[i]);
}

void rand_bool_element(bool *data, int num) {
    PRG prg;
    prg.random_bool(data, num);
}

template<typename T>
void rand_index(T *data, int num, T maxx, block seed = zero_block) {
    PRG prg(&seed);
    prg.random_data(data, num*sizeof(T));
    for(int i = 0; i < num; ++i)
        data[i] = data[i] % maxx;
}

uint64_t netio_usage(NetIO **ios, int num) {
    uint64_t use = 0ULL;
    for(int i = 0; i < num; ++i)
        use += ios[i]->counter;
    return use;
}
