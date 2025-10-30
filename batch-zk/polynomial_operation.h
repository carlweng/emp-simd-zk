#pragma once

#include <cstdint>
#include <cstring>
#include "vole/utility.h"
#include "seal/util/ntt.h"

namespace seal
{
    namespace util
    {
        static constexpr uint64_t bit_rev(uint64_t x, const size_t bit_len) {
            uint64_t mh = (1 << (bit_len - 1));
            uint64_t ml = 1;
            for (; mh >= ml; mh >>= 1, ml <<= 1) {
                if ((mh & x) && (ml & x)) {} 
                else if (!(mh & x) && !(ml & x)) {} 
                else if (!(mh & x) && (ml & x)) { x |= mh; x ^= ml; } 
                else { x |= ml; x ^= mh; }
            }
            return x;
        }

        static void inverse_ntt_cyclic_harvey(uint64_t p[], const NTTTables &seal_ntt_table) {
            inverse_ntt_negacyclic_harvey_lazy(p, seal_ntt_table);

            // i-th coefficient times ζ^i
            auto modulus = seal_ntt_table.modulus();
            auto log_poly_len = seal_ntt_table.coeff_count_power();
            auto poly_len = seal_ntt_table.coeff_count();
            auto zetas = seal_ntt_table.get_from_root_powers();
            for (size_t i = 0; i < poly_len; i++) {
                p[i] = multiply_uint_mod(p[i], zetas[bit_rev(i, log_poly_len)], modulus);
            }
        }
    } // namespace util
    
} // namespace seal


static void shift_interpolation_points(uint64_t p[], const seal::util::NTTTables &seal_ntt_table) {
    // intt on ring Z_q[x]/(x^n - 1)
    seal::util::inverse_ntt_cyclic_harvey(p, seal_ntt_table);

    // ntt on ring Z_q[x]/(x^n + 1)
    seal::util::ntt_negacyclic_harvey(p, seal_ntt_table);
}

inline void polynomial_multiply_point(uint64_t *z,
        const uint64_t *x, const uint64_t *y,
        int log_num_point, const seal::util::NTTTables &seal_ntt_table) {
    assert(seal_ntt_table.coeff_count_power() == log_num_point);
    assert(seal_ntt_table.modulus().value() == PR);
    uint64_t num_point = 1 << log_num_point;
    uint64_t *e = new uint64_t[2*num_point];
    memcpy(e, x, num_point*sizeof(uint64_t));
    memcpy(e+num_point, y, num_point*sizeof(uint64_t));
    shift_interpolation_points(e, seal_ntt_table);
    shift_interpolation_points(e+num_point, seal_ntt_table);

    for(auto i = 0; i < num_point; ++i)
        z[i] = mult_mod(x[i], y[i]);

    for(auto i = 0; i < num_point-1; ++i)
        z[i+num_point] =
            mult_mod(e[i], e[i+num_point]);

    delete[] e;
}

inline void polynomial_multiply_point_shift_only(uint64_t *z,
        const uint64_t *x, const uint64_t *y,
        int log_num_point, const seal::util::NTTTables &seal_ntt_table) {
    assert(seal_ntt_table.coeff_count_power() == log_num_point);
    assert(seal_ntt_table.modulus().value() == PR);
    uint64_t num_point = 1 << log_num_point;
    uint64_t *e = new uint64_t[2*num_point];
    memcpy(e, x, num_point*sizeof(uint64_t));
    memcpy(e+num_point, y, num_point*sizeof(uint64_t));
    shift_interpolation_points(e, seal_ntt_table);
    shift_interpolation_points(e+num_point, seal_ntt_table);

    for(auto i = 0; i < num_point-1; ++i)
        z[i] = mult_mod(e[i], e[i+num_point]);

    delete[] e;
}

inline void polynomial_multiply_degree_reduction_point(
        uint64_t *z,
        const uint64_t *x, const uint64_t *y,
        uint64_t num_point) {
    for(int i = 0; i < num_point; ++i) {
        z[i] = mult_mod(x[i], y[i]);
    }
}

inline void polynomial_addition_point(
        uint64_t *z,
        uint64_t *x, uint64_t *y,
        uint64_t num_point) {
    for(int i = 0; i < num_point; ++i) {
        z[i] = add_mod(x[i], y[i]);
    }
}
