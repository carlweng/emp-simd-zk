#include "emp-tool/emp-tool.h"
#include "vole/vole.h"
#include "batch-zk/polynomial_operation.h"
#include "batch-zk/lagrange.h"

void random_field_elements(uint64_t *a, int num) {
    PRG prg;
    prg.random_data(a, num*sizeof(uint64_t));
    for(int i = 0; i < num; ++i) a[i] = mod(a[i]);
}

void bench_ntt() {
    int log_poly_len = 6;
    seal::util::Pointer<seal::util::NTTTables> seal_ntt_table_ptr;
    seal::util::CreateNTTTables(log_poly_len, 
        std::vector<seal::Modulus>{seal::Modulus(PR)}, 
        seal_ntt_table_ptr, seal::MemoryPoolHandle::New());
    int test_n = 65536;
    for(int j = 6; j < 11; ++j) {
        log_poly_len = j;
        int poly_len = 1 << log_poly_len;
        uint64_t *x = new uint64_t[poly_len];
        random_field_elements(x, poly_len);

        auto start = clock_start();
        for(int i = 0; i < test_n; ++i)
            shift_interpolation_points(x, *seal_ntt_table_ptr);
        double tt = time_from(start)/test_n;
        std::cout << tt << "\t" << tt/poly_len << std::endl;
        delete[] x;
    }
}

void test_ntt() {
    uint64_t log_poly_len_low = 9;
    uint64_t log_poly_len_high = log_poly_len_low + 1;
    uint64_t poly_len_low = 1 << log_poly_len_low;
    uint64_t poly_len_high = 1 << log_poly_len_high;
    emp::PRG prg;
    uint64_t *x = new uint64_t[poly_len_high];
    uint64_t *y = new uint64_t[poly_len_high];
    uint64_t *z = new uint64_t[poly_len_high];
    uint64_t *buf = new uint64_t[poly_len_high];
    random_field_elements(x, poly_len_low);
    memset(x+poly_len_low, 0, poly_len_low*sizeof(uint64_t));
    memcpy(buf, x, poly_len_low*sizeof(uint64_t));
    random_field_elements(y, poly_len_low);
    memset(y+poly_len_low, 0, poly_len_low*sizeof(uint64_t));
    memcpy(buf+poly_len_low, y, poly_len_low*sizeof(uint64_t));

    seal::util::Pointer<seal::util::NTTTables> seal_ntt_table_ptr_low;
    seal::util::CreateNTTTables(log_poly_len_low, 
        std::vector<seal::Modulus>{seal::Modulus(PR)}, 
        seal_ntt_table_ptr_low, seal::MemoryPoolHandle::New());
    seal::util::Pointer<seal::util::NTTTables> seal_ntt_table_ptr_high;
    seal::util::CreateNTTTables(log_poly_len_high, 
        std::vector<seal::Modulus>{seal::Modulus(PR)}, 
        seal_ntt_table_ptr_high, seal::MemoryPoolHandle::New());

    seal::util::inverse_ntt_negacyclic_harvey(x, *seal_ntt_table_ptr_low);
    seal::util::ntt_negacyclic_harvey(x, *seal_ntt_table_ptr_high);

    seal::util::inverse_ntt_negacyclic_harvey(y, *seal_ntt_table_ptr_low);
    seal::util::ntt_negacyclic_harvey(y, *seal_ntt_table_ptr_high);

    delete[] x;
    delete[] y;
    delete[] z;
    delete[] buf;
}
uint64_t bit_rev(uint64_t x, const uint64_t bit_len);

void test_index() {
    auto N = 16;
    uint64_t LOGN = 4;

    for(int i = 0; i < N; ++i)
        std::cout << "index: " << i << "\t rev_index: " << bit_rev(i, LOGN) << "\t rev_double_index: " << bit_rev(i, LOGN+1) << std::endl;

    for(int i = N; i < 2*N; ++i)
        std::cout << "index: " << i << "\t rev_double_index: " << bit_rev(i, LOGN+1) << std::endl;
}

uint64_t powmod(uint64_t modulus, uint64_t bs, uint64_t idx);

uint64_t find_2nth_unity_root(uint64_t modulus, uint64_t poly_len);

void test_shift() {
    auto LOGN = 9;
    cout << "log n = " << LOGN << endl;
    uint64_t N = 1 << LOGN;
    uint64_t Q = PR; 
    // cout << "q = " << Q << endl;
    cout << "log q = " << (int)(log2((double)Q) + 0.5) << endl;


    seal::util::Pointer<seal::util::NTTTables> seal_ntt_table_ptr;
    seal::util::CreateNTTTables(LOGN, 
        std::vector<seal::Modulus>{seal::Modulus(Q)}, 
        seal_ntt_table_ptr, seal::MemoryPoolHandle::New());

    std::random_device rd;
    std::default_random_engine generator(rd());
    std::uniform_int_distribution<uint64_t> distribution(0, Q - 1);

    uint64_t poly[N];

    for (int i = 0; i < N; i++) {
        poly[i] = distribution(generator);
    }
    uint64_t poly_copy[N];
    memcpy(poly_copy, poly, N * sizeof(uint64_t));

    shift_interpolation_points(poly, *seal_ntt_table_ptr);

    // assume NTT on ring Z_q[x]/(x^n+1) is correct
    seal::util::inverse_ntt_negacyclic_harvey(poly, *seal_ntt_table_ptr);
    auto root = find_2nth_unity_root(Q, N);
    root = (__uint128_t)root * root % Q;
    // naive NTT on selected points (on ring Z_q[x]/(x^n-1))
    for (int i = 0; i < N; i = i * 3 + 1) {
        uint64_t curr_x = powmod(Q, root, bit_rev(i, LOGN));
        uint64_t acc = 0;
        uint64_t x_power = 1;
        for (int j = 0; j < N; j++) {
            acc += (__uint128_t)poly[j] * x_power % Q;
            acc %= Q;
            x_power = (__uint128_t)x_power * curr_x % Q;
        }

        if(acc != poly_copy[i]) error("shift ntt error\n");
    }
}

uint64_t evaluate_at_point(uint64_t a, uint64_t *x, int len) {
    uint64_t res = x[0];
    uint64_t a_power = a;
    for(int i = 1; i < len; ++i) {
        uint64_t t = mult_mod(a_power, x[i]);
        res = add_mod(t, res);
        a_power = mult_mod(a_power, a);
    }
    return res;
}

void test_ntt_poly_mult() {
    // parameters, polynomials degree 511
    uint64_t log_poly_len_low = 9;
    uint64_t log_poly_len_high = log_poly_len_low + 1;
    uint64_t poly_len_low = 1 << log_poly_len_low;
    uint64_t poly_len_high = 1 << log_poly_len_high;

    seal::util::Pointer<seal::util::NTTTables> seal_ntt_table_ptr_low;
    seal::util::CreateNTTTables(log_poly_len_low, 
        std::vector<seal::Modulus>{seal::Modulus(PR)}, 
        seal_ntt_table_ptr_low, seal::MemoryPoolHandle::New());
    seal::util::Pointer<seal::util::NTTTables> seal_ntt_table_ptr_high;
    seal::util::CreateNTTTables(log_poly_len_high, 
        std::vector<seal::Modulus>{seal::Modulus(PR)}, 
        seal_ntt_table_ptr_high, seal::MemoryPoolHandle::New());

    // buffers
    uint64_t *x = new uint64_t[poly_len_low];
    uint64_t *y = new uint64_t[poly_len_low];
    uint64_t *z = new uint64_t[poly_len_high];
    uint64_t *e = new uint64_t[poly_len_high];

    // random polynomials x[], y[], point values representation
    random_field_elements(x, poly_len_low);
    random_field_elements(y, poly_len_low);

    // evaluate x[], y[] at another 512 points
    memcpy(e, x, poly_len_low*sizeof(uint64_t));
    memcpy(e+poly_len_low, y, poly_len_low*sizeof(uint64_t));
    shift_interpolation_points(e, *seal_ntt_table_ptr_low);
    shift_interpolation_points(e+poly_len_low, *seal_ntt_table_ptr_low);

    // compute z[] = x[] * y[], point values representation
    for(auto i = 0; i < poly_len_low; ++i)
        z[i] = mult_mod(x[i], y[i]);

    for(auto i = 0; i < poly_len_low; ++i)
        z[i+poly_len_low] =
            mult_mod(e[i], e[i+poly_len_low]);

    // interpolation: x,y,z in coefficients representation
    seal::util::inverse_ntt_cyclic_harvey(z, *seal_ntt_table_ptr_high);
    seal::util::inverse_ntt_cyclic_harvey(x, *seal_ntt_table_ptr_low);
    seal::util::inverse_ntt_cyclic_harvey(y, *seal_ntt_table_ptr_low);

    // a point to evaluate
    uint64_t root = find_2nth_unity_root(PR, poly_len_high);
    uint64_t a = root;

    for(int i = 0; i < poly_len_high; ++i) {
        //random_field_elements(&a, 1);

        // polynomial evaluation
        uint64_t u = evaluate_at_point(a, x, poly_len_low);
        uint64_t v = evaluate_at_point(a, y, poly_len_low);
        uint64_t w = evaluate_at_point(a, z, poly_len_high);

        // result check if z[a] = x[a] * y[a]
        if(w != mult_mod(u, v))
           std::cout << w << " " << mult_mod(u, v) << std::endl;
        else std::cout << "correct" << std::endl;

        a = mult_mod(a, root);
    }

    delete[] x;
    delete[] y;
    delete[] z;
}

void connect_ntt_poly_mult_lagrange() {
    uint64_t log_poly_len_low = 4;
    uint64_t log_poly_len_high = log_poly_len_low + 1;
    uint64_t poly_len_low = 1 << log_poly_len_low;
    uint64_t poly_len_high = 1 << log_poly_len_high;
    seal::util::NTTTables seal_ntt_table(log_poly_len_low, seal::Modulus(PR));

    uint64_t *lag_basis_low = new uint64_t[poly_len_low];
    uint64_t *lag_basis_high = new uint64_t[poly_len_high];
    uint64_t *x = new uint64_t[poly_len_low];
    uint64_t *y = new uint64_t[poly_len_low];
    uint64_t *z = new uint64_t[poly_len_high];

    uint64_t root = find_2nth_unity_root(PR, poly_len_low);
    uint64_t sq_root = mult_mod(root, root);

    uint64_t r_power = 1ULL;

    //uint64_t *index = new uint64_t[poly_len_high];

    for(int l = 0; l < poly_len_high; ++l) {
        uint64_t lambda = r_power;
        random_field_elements(&lambda, 1);

        Lagrange lagrange(poly_len_low, log_poly_len_low, sq_root);
        Lagrange lagrange2(poly_len_high-1, log_poly_len_high, root);
        lagrange.lagBasis(lag_basis_low, lambda);
        lagrange2.lagBasis(lag_basis_high, lambda);

        random_field_elements(x, poly_len_low);
        random_field_elements(y, poly_len_low);

        polynomial_multiply_point(z, x, y, log_poly_len_low, seal_ntt_table);

        uint64_t a = 0, b = 0, c = 0;
        for(int i = 0; i < poly_len_low; ++i) {
            a = add_mod(a, mult_mod(x[i], lag_basis_low[i]));
            b = add_mod(b, mult_mod(y[i], lag_basis_low[i]));
        }
        /*intt_cyclic_ring(PR, log_poly_len_low, x);
        uint64_t l_power = 1ULL, tmp = 0ULL;
        for(int i = 0; i < poly_len_low; ++i) {
            tmp = add_mod(tmp, mult_mod(l_power, x[i]));
            l_power = mult_mod(l_power, lambda);
        }
        std::cout << a << " " << tmp << std::endl;*/
        for(int i = 0; i < poly_len_high-1; ++i) {
            uint64_t t = mult_mod(z[i], lag_basis_high[i]);
            c = add_mod(c, t);
        }

        //std::cout << mult_mod(a, b) << " " << c << std::endl;
        if(mult_mod(a, b) != c) error("wrong\n");

        r_power = mult_mod(r_power, root);
    }

    /*for(int l = 0; l < poly_len_high; ++l)
        std::cout << index[l] << std::endl;*/

    delete[] lag_basis_low;
    delete[] lag_basis_high;
    delete[] x;
    delete[] y;
    delete[] z;
}

// 这是在测什么？
// void test_unity_root_seq() {
//     uint64_t log_poly_len_low = 9;
//     uint64_t log_poly_len_high = log_poly_len_low + 1;
//     uint64_t poly_len_low = 1 << log_poly_len_low;
//     uint64_t poly_len_high = 1 << log_poly_len_high;
//     auto low = UnityRootSeq(PR, log_poly_len_low, true);
//     auto high = UnityRootSeq(PR, log_poly_len_high, true);

//     for(int i = 0; i < poly_len_low; ++i) {
//         for(int j = 0; j < poly_len_high; ++j) {
//             if(low.con_sequence_harvey[i] == high.con_sequence_harvey[j])
//                 std::cout << i << " " << j << std::endl;
//         }
//     }
// }

int main(void) {
    test_ntt();

    bench_ntt();
    
    test_ntt_poly_mult();

    test_shift();

    test_index();

    // test_unity_root_seq();

    connect_ntt_poly_mult_lagrange();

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

uint64_t bit_rev(uint64_t x, const uint64_t bit_len) {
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
