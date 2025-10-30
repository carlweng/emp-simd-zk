#include "emp-tool/emp-tool.h"
#include "vole/vole.h"
#include "batch-zk/auth_he.h"
#include "batch-zk/lagrange.h"
#include "test/test.h"

int threads = 4;

/*void test_commit() {
    AuthHe he;

    // verifier
    int N = 16, logN = 4;;
    uint64_t generator, lambda;
    emp::PRG prg;
    prg.random_data(&generator, sizeof(uint64_t));
    prg.random_data(&lambda, sizeof(uint64_t));
    generator = mod(generator);
    lambda = mod(lambda);
    Lagrange lag(N, logN, generator);
    uint64_t *lag_basis = new uint64_t[N];
    lag.lagBasis(lag_basis, lambda);

    std::vector<std::stringstream> ss0(N);
    he.verifierEnc(ss0, lag_basis, N);

    // prover
    he.proverSetLagBasisCtx(ss0, N, 0);

    std::stringstream ss1, ss2;
    uint64_t *wire_val = new uint64_t[2*N*he.n];
    prg.random_data(wire_val, 2*N*he.n*sizeof(uint64_t));
    for(auto i = 0; i < 2*N*he.n; ++i) wire_val[i] = mod(wire_val[i]);
    uint64_t *mask_val = new uint64_t[he.n];
    prg.random_data(mask_val, he.n*sizeof(uint64_t));
    for(auto i = 0; i < he.n; ++i) mask_val[i] = mod(mask_val[i]);
    he.proverCommit(ss1, wire_val, mask_val, N, he.n);
    he.proverCommit(ss2, wire_val+N*he.n, mask_val, N, he.n);

    // verifier
    std::vector<uint64_t> plain, plain_;
    he.verifierDecrypt(plain, ss1);
    he.verifierDecrypt(plain_, ss2);

    // correctness
    for(auto j = 0; j < he.n; ++j) {
        uint64_t t = 0, m;
        for(auto k = 0; k < N; ++k)
            t = add_mod(t, mult_mod(lag_basis[k], wire_val[j*N+k]));
        m = PR - mask_val[j];
        t = add_mod(t, m);
        if(t != plain[j])
            std::cout << t << " " << plain[j] << std::endl;
    }

    for(auto j = 0; j < he.n; ++j) {
        uint64_t t = 0, m;
        for(auto k = 0; k < N; ++k)
            t = add_mod(t, mult_mod(lag_basis[k], wire_val[N*he.n+j*N+k]));
        m = PR - mask_val[j];
        t = add_mod(t, m);
        if(t != plain_[j])
            std::cout << t << " " << plain_[j] << std::endl;
    }


    delete[] lag_basis;
    delete[] wire_val;
}*/

// bench
void test_commit_bench() {
    std::shared_ptr<AuthHe> he_p = AuthHe::create();
    std::shared_ptr<AuthHe> he_v = AuthHe::create();

    // verifier
    int logN = 9, logN_high = logN+1;
    int N = 1 << logN, N_high = 1 << logN_high;
    uint64_t root, lambda;
    emp::PRG prg;
    prg.random_data(&root, sizeof(uint64_t));
    prg.random_data(&lambda, sizeof(uint64_t));
    root = mod(root);
    lambda = mod(lambda);
    Lagrange lag(N, logN, mult_mod(root, root));
    Lagrange lag_high(N_high, logN_high, root);
    uint64_t *lag_basis = new uint64_t[N];
    uint64_t *lag_basis_high = new uint64_t[N_high];
    lag.lagBasis(lag_basis, lambda);
    lag_high.lagBasis(lag_basis_high, lambda);

    // verifier generate seeds
    std::vector<seal::prng_seed_type> public_seed(2);
    std::vector<seal::prng_seed_type> noise_seed(2);
    for(int i = 0; i < 2; ++i) {
        rand_field_element(public_seed[i].data(), 8);
        rand_field_element(noise_seed[i].data(), 8);
    }

    // verifier encrypt lagrange basis
    std::stringstream ss0, ss1;
    he_v->verifierEnc(ss0, lag_basis, N, logN, public_seed[0], noise_seed[0]);
    he_v->verifierEnc(ss1, lag_basis_high, N_high, logN_high, public_seed[1], noise_seed[1]);

    // rotation key
    std::stringstream ss_rot;
    int log_[2];
    log_[0] = logN; log_[1] = logN_high;
    he_v->rotationKeySave(ss_rot, log_, threads);
    he_p->rotationKeyLoad(ss_rot, log_, threads);

    // prover set lagrange basis ciphertexts by rotation
    ThreadPool pool(threads);
    he_p->proverSetLagBasisCtx(ss0, logN, 0, &pool, threads);
    he_p->proverSetLagBasisCtx(ss1, logN_high, 1, &pool, threads);

    // random wire and mask values
    uint64_t *wire_val = new uint64_t[N_high*he_p->n];
    rand_field_element(wire_val, N_high*he_p->n);
    uint64_t *mask_val = new uint64_t[2*he_p->n];
    rand_field_element(mask_val, 2*he_p->n);

    // prover oblivious polynomial evaluation
    std::stringstream* ss2[2];
    ss2[0] = new std::stringstream;
    ss2[1] = new std::stringstream;
    uint64_t *mask[2];
    mask[0] = mask_val;
    mask[1] = mask_val+he_p->n;
    std::vector<int> num_batch = {N, N_high-1};
    he_p->proverCommitRot(ss2, wire_val, mask, num_batch.data(), he_p->n);

    // verifier
    std::vector<uint64_t> plain, plain_;
    he_v->verifierDecrypt(plain, *ss2[0]);
    he_v->verifierDecrypt(plain_, *ss2[1]);

    // correctness
    for(auto j = 0; j < he_v->n; ++j) {
        uint64_t t = 0, m;
        for(auto k = 0; k < N; ++k)
            t = add_mod(t, mult_mod(lag_basis[k], wire_val[j*N_high+k]));
        m = PR - mask_val[j];
        t = add_mod(t, m);
        if(t != plain[j])
            std::cout << t << " " << plain[j] << std::endl;
    }

    for(auto j = 0; j < he_v->n; ++j) {
        uint64_t t = 0, m;
        for(auto k = 0; k < N_high; ++k)
            t = add_mod(t, mult_mod(lag_basis_high[k], wire_val[j*N_high+k]));
        m = PR - mask_val[he_v->n+j];
        t = add_mod(t, m);
        if(t != plain_[j])
            std::cout << t << " " << plain_[j] << std::endl;
    }


    delete[] lag_basis;
    delete[] lag_basis_high;
    delete[] wire_val;
    delete[] mask_val;
}

int main(void) {
    //test_commit();

    test_commit_bench();

    return 0;
}
