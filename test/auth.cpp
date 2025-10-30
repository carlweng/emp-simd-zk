#include "emp-tool/emp-tool.h"
#include "batch-zk/auth.h"

int party, port;
const int threads = 4;

void test_auth(NetIO **ios) {
    int B = 1024, logB = 10;;
    uint64_t root = find_2nth_unity_root(PR, (uint64_t)B);
    uint64_t lambda;
    PRG prg;

    uint64_t *wire_val = new uint64_t[B];
    VoleTriple<NetIO> *vole = new VoleTriple<NetIO>(3-party, threads, ios);

    if(party == ALICE) {
        Auth<NetIO> auth(party, B, root, ios[0]);
        ios[0]->flush();

        // for test
        for(int i = 0; i < B; ++i) {
            std::stringstream ss;
            ss.str("");
            auth.auth_he.lag_basis_ctx[i][0].save(ss);
            auth.auth_he.lag_basis_ctx[i][1].save(ss);
            auth.send(ss, ios[0]);
            ios[0]->flush();
        }

        vole->setup();
        __uint128_t *vole_buf = new __uint128_t[auth.auth_he.n];
        vole->extend(vole_buf, auth.auth_he.n);

        prg.random_data(wire_val, B*sizeof(uint64_t));
        for(int i = 0; i < B; ++i) wire_val[i] = mod(wire_val[i]);

        //for(int i = 0; i < auth.auth_he.n; ++i)
            auth.pecCom(wire_val, _mm_extract_epi64((block)vole_buf[0], 1));
        auth.pecComFinal();
        ios[0]->recv_data(&lambda, sizeof(uint64_t));
        auth.pecComOpen(ios[0], lambda);

        ios[0]->send_data(wire_val, B*sizeof(uint64_t));
        ios[0]->send_data(vole_buf, sizeof(__uint128_t));
    } else {
        uint64_t delta;
        prg.random_data(&lambda, sizeof(uint64_t));
        prg.random_data(&delta, sizeof(uint64_t));
        lambda = mod(lambda);
        delta = mod(delta);
        Auth<NetIO> auth(party, B, lambda, root, ios[0]);
        ios[0]->flush();

        // for test
        Lagrange lagrange(B, logB, root);
        uint64_t *lag_basis = new uint64_t[B];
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

        vole->setup(delta);
        uint64_t *vole_buf = new uint64_t[auth.auth_he.n];
        vole->extend(vole_buf, auth.auth_he.n);

        ios[0]->send_data(&lambda, sizeof(uint64_t));
        auth.pecComOpen(ios[0], lambda);
        __uint128_t val_mac;
        ios[0]->recv_data(wire_val, B*sizeof(uint64_t));
        ios[0]->recv_data(&val_mac, sizeof(__uint128_t));
        block t = (block)val_mac;
        uint64_t val = _mm_extract_epi64(t, 1);
        uint64_t mac = _mm_extract_epi64(t, 0);
        uint64_t m = 0ULL;
        for(int i = 0; i < B; ++i)
            m = add_mod(m, mult_mod(wire_val[i], auth.lag_basis[i]));
        uint64_t s = add_mod(m, PR - val);
        if(s != auth.ope_plain[0][0]) error("ahe enc/dec error\n");

        s = mult_mod(s, delta);
        vole_buf[0] = add_mod(vole_buf[0], PR - s);

        m = mult_mod(m, delta);
        m = add_mod(vole_buf[0], m);
        if(m != mac) error("vole error\n");
    }
}

int main(int argc, char **argv) {
    parse_party_and_port(argv, &party, &port);
    NetIO **ios = new NetIO*[threads];
	for(int i = 0; i < threads; ++i)
		ios[i] = new NetIO(party == ALICE?nullptr:"127.0.0.1",port+i);

    test_auth(ios);

    for(int i = 0; i < threads; ++i)
        delete ios[i];
    delete[] ios;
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
