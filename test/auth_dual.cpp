#include "emp-tool/emp-tool.h"
#include "batch-zk/auth_dual.h"

int party, port;
const int threads = 4;

void test_auth(NetIO **ios) {
    int B = 128, logB = 7;
    uint64_t root = find_2nth_unity_root(PR, (uint64_t)B);
    uint64_t lambda;
    PRG prg;

    uint64_t *wire_val;
    VoleTriple<NetIO> *vole = new VoleTriple<NetIO>(3-party, threads, ios);

    if(party == ALICE) {
        AuthDual<NetIO> auth(party, B, 0ULL, root, ios[0]);

        // for test
        /*for(int j = 0; j < 2; ++j) {
            for(int i = 0; i < auth.num_batch[j]; ++i) {
                std::stringstream ss;
                ss.str("");
                auth.auth_he.lag_basis_ctx[j][i].save(ss, false);
                auth.send(ss, ios[0]);
                ios[0]->flush();
            }
        }*/

        vole->setup();
        __uint128_t *vole_buf = new __uint128_t[3];
        vole->extend(vole_buf, 3);

        wire_val = new uint64_t[auth.num_batch[1]];
        prg.random_data(wire_val, auth.num_batch[1]*sizeof(uint64_t));
        for(int i = 0; i < auth.num_batch[1]; ++i) wire_val[i] = mod(wire_val[i]);

        //for(int i = 0; i < auth.auth_he.n; ++i)
        auth.pecCom(wire_val,
                _mm_extract_epi64((block)vole_buf[0], 1),
                _mm_extract_epi64((block)vole_buf[1], 1));
        auth.pecCom(wire_val, _mm_extract_epi64((block)vole_buf[2], 1));
        auth.pecComFinal();
        ios[0]->recv_data(&lambda, sizeof(uint64_t));
        auth.pecComOpen(ios[0], lambda);

        ios[0]->send_data(wire_val, auth.num_batch[1]*sizeof(uint64_t));
        ios[0]->send_data(vole_buf, 3*sizeof(__uint128_t));

        delete[] wire_val;
        delete vole;
        delete[] vole_buf;
    } else {
        uint64_t delta;
        prg.random_data(&lambda, sizeof(uint64_t));
        prg.random_data(&delta, sizeof(uint64_t));
        lambda = mod(lambda);
        delta = mod(delta);
        AuthDual<NetIO> auth(party, B, lambda, root, ios[0]);
        wire_val = new uint64_t[auth.num_batch[1]];

        // for test
        /*for(int j = 0; j < 2; ++j) {
            Lagrange lagrange(auth.num_batch[j], auth.log_num_batch[j], auth.root[j]);
            uint64_t *lag_basis = new uint64_t[auth.num_batch[j]];
            lagrange.lagBasis(lag_basis, lambda);
            for(int i = 0; i < B; ++i) {
                std::stringstream ss;
                ss.str("");
                auth.recv(ss, ios[0]);
                std::vector<uint64_t> plain;
                auth.auth_he.verifierDecrypt(plain, ss);
                for(int j = 0; j < auth.auth_he.n; ++j)
                    if(plain[j] != lag_basis[i])
                        error("wrong ciphertext content\n");
            }
            delete[] lag_basis;
        }*/

        vole->setup(delta);
        uint64_t *vole_buf = new uint64_t[3];
        vole->extend(vole_buf, 3);

        ios[0]->send_data(&lambda, sizeof(uint64_t));
        auth.pecComOpen(ios[0], lambda);
        __uint128_t val_mac[3];
        ios[0]->recv_data(wire_val, auth.num_batch[1]*sizeof(uint64_t));
        ios[0]->recv_data(val_mac, 3*sizeof(__uint128_t));

        for(int j = 0; j < 2; ++j) {
            block t = (block)val_mac[j];
            uint64_t val = _mm_extract_epi64(t, 1);
            uint64_t mac = _mm_extract_epi64(t, 0);
            uint64_t m = 0ULL;
            for(int i = 0; i < auth.num_batch[j]; ++i)
                m = add_mod(m, mult_mod(wire_val[i], auth.lag_basis[j][i]));
            uint64_t s = add_mod(m, PR - val);
            if(s != auth.ope_plain[j][0][0]) error("ahe enc/dec error\n");

            s = mult_mod(s, delta);
            vole_buf[j] = add_mod(vole_buf[j], PR - s);

            m = mult_mod(m, delta);
            m = add_mod(vole_buf[j], m);
            if(m != mac) error("vole error\n");
        }

        block t = (block)val_mac[2];
        uint64_t val = _mm_extract_epi64(t, 1);
        uint64_t mac = _mm_extract_epi64(t, 0);
        uint64_t m = 0ULL;
        for(int i = 0; i < auth.num_batch[0]; ++i)
            m = add_mod(m, mult_mod(wire_val[i], auth.lag_basis[0][i]));
        uint64_t s = add_mod(m, PR - val);
        if(s != auth.ope_plain[2][0][0]) error("ahe enc/dec error\n");

        s = mult_mod(s, delta);
        vole_buf[2] = add_mod(vole_buf[2], PR - s);

        m = mult_mod(m, delta);
        m = add_mod(vole_buf[2], m);
        if(m != mac) error("vole error\n");

        delete[] vole_buf;
    }
}

int main(int argc, char **argv) {
    parse_party_and_port(argv, &party, &port);
    for(int i = 0; i < 16; ++i) {
        NetIO **ios = new NetIO*[threads];
        for(int i = 0; i < threads; ++i)
            ios[i] = new NetIO(party == ALICE?nullptr:"127.0.0.1",port+i);

        test_auth(ios);

        for(int i = 0; i < threads; ++i)
            delete ios[i];
        delete[] ios;
    }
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

