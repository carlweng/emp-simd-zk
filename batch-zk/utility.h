#pragma once

#include "emp-tool/emp-tool.h"
#include "vole/vole.h"

static const int CIRCUIT = 3;

static const int array_batch_limit = 16;

inline void random_linear_comb_coefficients_fp(block *random_coefficients,
        int num, block seed) {
    PRP prp(seed);
    uint64_t index = 0;
    for(int i = 0; i < num; ++i, index += 2)
        random_coefficients[i] = makeBlock(index+1, index);
    prp.permute_block(random_coefficients, num);
    for(int i = 0; i < num; ++i)
        random_coefficients[i] = vec_mod(random_coefficients[i]);
}

/*inline void random_linear_comb_inplace(block *target_vec,
        block *random_coefficients, int num) {
    for(int i = 0; i < num; ++i)
        target_vec[i] = mult_mod(target_vec[i], random_coefficients[i]);
}*/

inline uint64_t uint64_vector_sum_up(block *vec, int num) {
    for(int i = 1; i < num; ++i) {
        vec[0] = _mm_add_epi64(vec[0], vec[i]);
        vec[0] = vec_partial_mod(vec[0]);
    }
    uint64_t ret = _mm_extract_epi64(vec[0], 0) + _mm_extract_epi64(vec[0], 1);
    return (ret>=PR)?ret-PR:ret;
}

inline void coefficient_gen_from_seed(uint64_t *coefficient,
        block seed, int num) {
    int num_block = num/2;
    block *coefficient_block = (block*)coefficient;
    for(uint64_t i = 0; i < num_block; ++i)
        coefficient_block[i] = makeBlock(0ULL, i);
    PRP prp(seed);
    prp.permute_block(coefficient_block, num_block);
    for(int i = 0; i < num; ++i)
        coefficient[i] = mod(coefficient[i]);
}

template<typename IO>
inline uint64_t netIOUsage(IO **ios, int num) {
    uint64_t bytes = 0;
    for(int i = 0; i < num; ++i) {
        bytes += ios[i]->counter;
    }
    return bytes;
}


