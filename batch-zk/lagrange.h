#pragma once

#include <vector>

static uint64_t __bit_rev(uint64_t x, const uint64_t bit_len) {
    uint64_t mh = (1 << (bit_len - 1));
    uint64_t ml = 1;
    for (; mh >= ml; mh >>= 1, ml <<= 1) {
        if ((mh & x) && (ml & x)) {
        } else if (!(mh & x) && !(ml & x)) {
        } else if (!(mh & x) && (ml & x)) {
            x |= mh;
            x ^= ml;
        } else {
            x |= ml;
            x ^= mh;
        }
    }
    return x;
}

class Lagrange {
public:
    int N, logN;
    std::vector<uint64_t> root_of_unity;
    std::vector<uint64_t> lag_basis_denominator;

    Lagrange() {
    
    }

    Lagrange(int _N, int _logN_ceil, uint64_t unity_root)
        : N(_N), logN(_logN_ceil) {
        setRootOfUnity(unity_root);
        setLagBasisDenominator();
        //logN = log2(_N);
        if((1<<logN)-N > 1)
            abort();
    }

    void setRootOfUnity(uint64_t root) {
        root_of_unity.resize(N);
        root_of_unity[0] = 1ULL;
        root_of_unity[1] = root;
        for(int i = 2; i < N; ++i)
            root_of_unity[i] = mult_mod(root_of_unity[i-1], root);
    }

    void setLagBasisDenominator() {
        lag_basis_denominator.resize(N);
        std::vector<uint64_t> lag_basis_inverse;
        int table_sz = N * N;
        lag_basis_inverse.resize(table_sz);
        for(int i = 0; i < N; ++i) {
            lag_basis_inverse[i*N+i] = 1ULL;
            for(int j = i+1; j < N; ++j) {
                uint64_t t = add_mod(root_of_unity[i],
                        PR - root_of_unity[j]);
                t = fieldMultInv(t);
                lag_basis_inverse[i*N+j] = t;
                lag_basis_inverse[j*N+i] = PR - t;
            }
        }

        for(int i = 0; i < N; ++i) {
            uint64_t t = lag_basis_inverse[i*N];
            for(int j = 1; j < N; ++j)
                t = mult_mod(t, lag_basis_inverse[i*N+j]);
            lag_basis_denominator[i] = t;
        }
    }

    uint64_t fieldMultInv(uint64_t x) {
        return powerMod(x, PR-2);
    }

    uint64_t powerMod(uint64_t x, uint64_t y) {
        if (y == 0) return 1;
        uint64_t p = powerMod(x, y>>1);
        p = mult_mod(p, p);
        uint64_t choice[2];
        choice[0] = p;
        choice[1] = mult_mod(x, p);
        return choice[y & 1ULL];
    }

    void lagBasis(uint64_t *basis, uint64_t x) {
        std::vector<uint64_t> xmroot(N);
        for(int i = 0; i < N; ++i) {
            xmroot[i] = PR - root_of_unity[i];
            xmroot[i] = add_mod(x, xmroot[i]);
        }
        int maxi = (1<<logN);
        for(int i = 0; i < maxi; ++i) {
            int index = __bit_rev(i, logN);
            if(index >= N)
                continue;
            uint64_t product = 1ULL;
            for(int j = 0; j < i; ++j)
                product = mult_mod(product, xmroot[j]);
            for(int j = i+1; j < N; ++j)
                product = mult_mod(product, xmroot[j]);
            basis[index] = mult_mod(product,
                    lag_basis_denominator[i]);
        }
    }
};
