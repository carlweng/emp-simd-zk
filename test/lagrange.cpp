#include "emp-tool/emp-tool.h"
#include "vole/vole.h"
#include "batch-zk/lagrange.h"
#include "batch-zk/polynomial_operation.h"
#include "test/test.h"
#include <stdint.h>

uint64_t find_2nth_unity_root(uint64_t modulus, uint64_t poly_len);

void test_mod_inverse(Lagrange &lag) {
    PRG prg;
    int test_n = 1000;
    vector<uint64_t> x(test_n);
    prg.random_data(x.data(), test_n*sizeof(uint64_t));
    for(int i = 0; i < test_n; ++i)
        x[i] = mod(x[i]);

    for(int i = 0; i < test_n; ++i) {
        uint64_t y = lag.fieldMultInv(x[i]);
        y = mult_mod(x[i], y);
        if(y != 1ULL) error("lagrange mod inverse error\n");
    }
}

void test_interpolation(int N) {
    PRG prg;
    int test_n = N;
    int logN = (int)log2(N);
    uint64_t *x = new uint64_t[test_n];
    uint64_t *y = new uint64_t[test_n];
    prg.random_data(x, test_n*sizeof(uint64_t));
    for(int i = 0; i < test_n; ++i)
        x[i] = mod(x[i]);

    uint64_t unity_root = find_2nth_unity_root(PR, N);
    uint64_t sq_unity_root = mult_mod(unity_root, unity_root);
    Lagrange lag(N, logN, sq_unity_root);

    uint64_t *basis = new uint64_t[N];
    /*for(int i = 0; i < N; ++i) {
        lag.lagBasis(basis, lag.root_of_unity[i]);
        uint64_t res = 0ULL;
        for(int j = 0; j < N; ++j)
            res = add_mod(res, mult_mod(basis[j], x[j]));
        if(res != x[i]) error("lagrange interpolation error\n");
    }*/

    uint64_t rand_point;
    for(int k = 0; k < N; k+=2) {
        prg.random_data(&rand_point, sizeof(uint64_t));
        rand_point = mod(rand_point);
        lag.lagBasis(basis, rand_point);
        uint64_t eva_lag = 0ULL;
        for(int j = 0; j < N; ++j)
            eva_lag = add_mod(eva_lag, mult_mod(basis[j], x[j]));

        seal::util::Pointer<seal::util::NTTTables> seal_ntt_table_ptr;
        seal::util::CreateNTTTables(logN, 
            std::vector<seal::Modulus>{seal::Modulus(PR)}, seal_ntt_table_ptr, seal::MemoryPoolHandle::New());
        memcpy(y, x, test_n*sizeof(uint64_t));
        seal::util::inverse_ntt_cyclic_harvey(y, *seal_ntt_table_ptr);
        uint64_t eva_ntt = y[0];
        uint64_t r_power = rand_point;
        for(int j = 1; j < N; ++j) {
            eva_ntt = add_mod(eva_ntt, mult_mod(r_power, y[j]));
            r_power = mult_mod(r_power, rand_point);
        }

        if(eva_lag != eva_ntt) error("lagrange and ntt aren't consistent\n");
    }

    delete[] basis;
    delete[] x;
}

int main(void) {
    PRG prg;

    int N = 1024;
 
    //test_mod_inverse(lag);

    test_interpolation(N);

    return 0;
}

// ------------------------------- helper functions ------------------
uint64_t powmod(uint64_t modulus, uint64_t bs, uint64_t idx) {
    uint128_t t = 1, mask = 1;
    while (mask <= idx) {
        mask <<= 1;
    }
    mask >>= 1;
    while (mask) {
        t = t * t % modulus;
        if (mask & idx) {
            t *= bs;
            t %= modulus;
        }
        mask >>= 1;
    }
    return t;
}

uint64_t find_2nth_unity_root(uint64_t modulus, uint64_t poly_len) {
    if ((modulus - 1) % (2 * poly_len) != 0) {
        throw std::invalid_argument("2N doesn't divide (Q-1)");
    }
    uint64_t root_of_unity = 2;
    while (true) {
        if (powmod(modulus, root_of_unity, (modulus - 1) / 2) == modulus - 1) {
            break;
        }
        root_of_unity++;
    }
    root_of_unity = powmod(modulus, root_of_unity, (modulus - 1) / (2 * poly_len));
    return root_of_unity;
}

