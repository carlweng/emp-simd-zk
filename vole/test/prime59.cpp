#include "vole/prime59.h"

void prime59_test() {
    PRG prg;
    uint64_t x[2];
    prg.random_data(x, 2*sizeof(uint64_t));
    Prime59 x1(x[0]);                     // x1 = mod(x[0])
    Prime59 x2;                           // x2 = mod(x[0])
    x2.val = x[0] % PR;
    if(x1 != x2)
        error("uint64 modulo fails\n");

    x2 = x[1]; 
    Prime59 x3 = x1 + x2;
    uint64_t x4 = ((x[0]%PR) + (x[1]%PR)) % PR;
    if(x3 != x4)
        error("uint64 add_mod fails\n");

    block y1 = makeBlock(x[0], x[1]);
    y1 = Prime59::vec_mod(y1);
    if(x2 != _mm_extract_epi64(y1, 0)) //???
        error("uint64 vec_mod fails\n");
    if(x1 != _mm_extract_epi64(y1, 1))
        error("uint64 vec_mod fails\n");

    x3 = x1 * x2;
    __uint128_t y2 = (__uint128_t)x1.val;
    __uint128_t y3 = (__uint128_t)x2.val;
    __uint128_t y4 = (y2 * y3) % (__uint128_t)PR;
    if(x3 != (uint64_t)y4) {
        error("uint64 mult_mod fails\n");
    }

    block y5 = Prime59::mult_mod(y1, x1.val);
    if((x1 * x2) != _mm_extract_epi64(y5, 0))
        error("uint64 vec_mult_mod fails\n");
    if((x1 * x1) != _mm_extract_epi64(y5, 1))
        error("uint64 vec_mult_mod fails\n");
}

int main(void) {

    for(int i = 0; i < 65536; ++i) {
      prime59_test();
    }

    return 0;
}
