#include "vole/utility.h"

void mod_test64() {
    PRG prg;
    uint64_t x[2];
    prg.random_data(x, 2*sizeof(uint64_t));
    uint64_t x1 = mod(x[0]);
    uint64_t x2 = x[0] % PR;
    if(x1 != x2)
        error("uint64 modulo fails\n");

    x2 = mod(x[1]);
    uint64_t x3 = add_mod(x1, x2);
    uint64_t x4 = (x1 + x2) % PR;
    if(x3 != x4)
        error("uint64 add_mod fails\n");

    block y1 = makeBlock(x[0], x[1]);
    y1 = vec_mod(y1);
    if(_mm_extract_epi64(y1, 0) != x2)
        error("uint64 vec_mod fails\n");
    if(_mm_extract_epi64(y1, 1) != x1)
        error("uint64 vec_mod fails\n");

    x3 = mult_mod(x1, x2);
    assert(x3 < PR);
    __uint128_t y2 = (__uint128_t)x1;
    __uint128_t y3 = (__uint128_t)x2;
    __uint128_t y4 = (y2 * y3) % pr;
    assert(y4 < PR);
    if(x3 != y4) {
        std::cout << x3 << " " << (uint64_t)y4 << std::endl;
        error("uint64 mult_mod fails\n");
    }

    block y5 = mult_mod(y1, x1);
    if(_mm_extract_epi64(y5, 0) != mult_mod(x1, x2))
        error("uint64 vec_mult_mod fails\n");
    if(_mm_extract_epi64(y5, 1) != mult_mod(x1, x1))
        error("uint64 vec_mult_mod fails\n");

    /*y5 = mult_mod(y1, y1);
    if(_mm_extract_epi64(y5, 0) != mult_mod(x2, x2))
        error("uint64 vec_mult_mod fails\n");
    if(_mm_extract_epi64(y5, 1) != mult_mod(x1, x1))
        error("uint64 vec_mult_mod fails\n");*/
}

void mod_test128() {
    PRG prg;
    uint64_t a;
    prg.random_data(&a, sizeof(uint64_t));
    __uint128_t x = (__uint128_t)makeBlock(0ULL, a);
    __uint128_t x1 = mod(x);
    __uint128_t x2 = x % pr;
    if(x1 != x2)
        error("uint128 modulo correctness fails\n");
}

int main(void) {

    for(int i = 0; i < 65536; ++i) {
        mod_test64();
        mod_test128();
    }

    return 0;
}
