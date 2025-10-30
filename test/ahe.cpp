#pragma once
#include <chrono>
#include <unistd.h>
#include <sstream>
#include "seal/seal.h"
#include "emp-tool/emp-tool.h"
#include "vole/vole.h"
#include "test/test.h"
#include "batch-zk/seal_patch.h"

int party, port;

static void test_bgv() {
    std::cout << "bgv test" << std::endl;    
    const uint64_t logn = 13;
    const uint64_t n = 1<<logn;
    seal::EncryptionParameters bgv_params(seal::scheme_type::bgv);
    const uint64_t t = PR;
    bgv_params.set_plain_modulus(t);
    bgv_params.set_poly_modulus_degree(n);
    bgv_params.set_coeff_modulus(seal::CoeffModulus::Create(n, std::vector<int>{54, 54, 55, 55}));

    std::cout << "number of packed elements: " << n << std::endl;

    assert(bgv_params.coeff_modulus()[0].value() != t && 
           bgv_params.coeff_modulus()[1].value() != t && 
           bgv_params.coeff_modulus()[2].value() != t &&
           bgv_params.coeff_modulus()[3].value() != t);
    
    seal::SEALContext bgv_context(bgv_params);
    std::cout << "generate bgv context" << std::endl;

    const uint64_t rns_size = bgv_params.coeff_modulus().size();

    seal::KeyGenerator kg(bgv_context);
    seal::SecretKey sk = kg.secret_key();
    std::cout << "generate bgv secret key" << std::endl;

    seal::BatchEncoder ecd(bgv_context);
    seal::EncryptorExtended enc(bgv_context, sk);
    seal::Decryptor dec(bgv_context, sk);
    seal::Evaluator eval(bgv_context);
    std::cout << "init encoder, encryptor, decryptor, evaluator" << std::endl;

    seal::Ciphertext x_cph;
    seal::Ciphertext x_cph_compressed;

    std::random_device r;
    std::default_random_engine e1(r());
    std::uniform_int_distribution<uint64_t> uniform_num(0, t-1);

    seal::Plaintext x_plain;
    seal::Plaintext y_plain;
    seal::Plaintext z_plain;
    vector<uint64_t> x_vec;
    vector<uint64_t> y_vec;
    vector<uint64_t> z_vec;
    for (size_t i = 0; i < n; i++) {
        x_vec.push_back(mod(uniform_num(e1)));
        y_vec.push_back(mod(uniform_num(e1)));
        z_vec.push_back(mod(uniform_num(e1)));
    }
    ecd.encode(x_vec, x_plain);
    ecd.encode(y_vec, y_plain);
    ecd.encode(z_vec, z_plain);
    std::cout << "encode plaintexts" << std::endl;

    // generate seeds
    seal::prng_seed_type public_seed;
    seal::prng_seed_type noise_seed;
    for(int i = 0; i < 8; ++i) {
        public_seed[i] = i+1;
        noise_seed[i] = i+9;
    }

    std::stringstream ss, ss_repeat;
    // encryption
    auto start = emp::clock_start();
    enc.encrypt_symmetric(bgv_context, sk, x_plain, public_seed, noise_seed, x_cph_compressed);
    ss.str("");
    x_cph_compressed.save(ss);
    std::cout << "encryption: " << emp::time_from(start) << " us" << std::endl;

    // repeat encryption with same seeds
    seal::Ciphertext x_cph_repeat;
    enc.encrypt_symmetric(bgv_context, sk, x_plain, public_seed, noise_seed, x_cph_repeat);
    x_cph_repeat.save(ss_repeat);
    std::cout << "ciphertext size: " << ss.str().length() << " bytes" << std::endl;
    if(ss.str().length() != ss_repeat.str().length()) {
        throw("encryption from seeds length error");
    }
    if(memcmp(ss.str().c_str(), ss_repeat.str().c_str(), ss.str().length()) != 0) {
        throw("encryption from seeds cph error");
    }

    x_cph.load(bgv_context, ss);
 
    // decryption
    start = emp::clock_start();
    seal::Plaintext x_plain_decrypted;
    dec.decrypt(x_cph, x_plain_decrypted);
    std::cout << "decryption: " << emp::time_from(start) << " us" << std::endl;

    // decoding
    start = emp::clock_start();
    vector<uint64_t> x_vec_decrypted;
    ecd.decode(x_plain_decrypted, x_vec_decrypted);
    std::cout << "decode: " << emp::time_from(start) << " us" << std::endl;

    // check enc/dec correctness
    if(x_plain_decrypted.to_string() != x_plain.to_string()) {
        throw invalid_argument("enc/dec error");
    }
    if(memcmp(x_vec_decrypted.data(), x_vec.data(), n*sizeof(uint64_t)) != 0) {
        throw invalid_argument("enc/dec error");
    }

    // multiply plaintext
    start = emp::clock_start();
    eval.multiply_plain_inplace(x_cph, y_plain);
    std::cout << "multiply plain: " << emp::time_from(start) << " us" << std::endl;
 
    // subtract plaintext
    start = emp::clock_start();
    eval.sub_plain_inplace(x_cph, z_plain);
    std::cout << "sub plain: " << emp::time_from(start) << " us" << std::endl;

    // check ciphertext decryptable
    if (dec.invariant_noise_budget(x_cph) == 0) {
        throw std::logic_error("ciphertext turned undecryptable");
    }

    // decryption
    start = emp::clock_start();
    dec.decrypt(x_cph, x_plain_decrypted);
    std::cout << "decryption: " << emp::time_from(start) << " us" << std::endl;

    // decoding
    start = emp::clock_start();
    ecd.decode(x_plain_decrypted, x_vec_decrypted);
    std::cout << "decode: " << emp::time_from(start) << " us" << std::endl;

    // check eval correctness
    for(int i = 0; i < n; ++i)
        if(x_vec_decrypted[i] != add_mod(mult_mod(x_vec[i], y_vec[i]), PR-z_vec[i]))
            throw invalid_argument("evaluation error");
}

/*
void test_rotation() {
    uint64_t logn, n, rns_size, t;
    bgv::RlweRnsParams bgv_params = bgv::RlweRnsParams(13, std::vector<int>{59,59,59}, 59);
    logn = bgv_params.log_poly_len();
    n = 1<<logn;
    rns_size = bgv_params.rns_size();
    t = PR;
    bgv_params.set_plain_base_modulus(t);
    bgv_params.set_scheme_name(rlwe::rns::SchemeType::BGV); 

    bgv::Encoder ecd(logn, t);
    bgv::SecretKey sk = bgv::SecretKey(bgv_params);
    auto start = clock_start();
    bgv::CustomGaloisKeySet glks(sk, std::vector<int>{1});
    std::cout << "galois key set: " << time_from(start) << std::endl;

    // test save/load
    std::stringstream ss;
    glks.save(ss, std::vector<int>{1});
    bgv::CustomGaloisKeySet glks_;
    glks_.load(ss, std::vector<int>{1});

    bgv::Plaintext ptx(bgv_params, rns_size);
    vector<u64> input(n);
    for (size_t i = 0; i < n; ++i)
        input[i] = 951*n+87;
    ecd.encode(input, ptx);
    bgv::Ciphertext ctx = bgv::encrypt(sk, ptx);
    bgv::Ciphertext ctx_copy = ctx;

    start = clock_start();

    int repeat = 1, num_step = 1024;
    double tt = 0.0;
    for(int j = 0; j < repeat; ++j) {
        for(int i = 0; i < num_step; ++i) {
            start = clock_start();
            rotate_inplace(ctx, 1, glks_);
            bgv::Ciphertext res_ctx = ctx;
            bgv::multiply_plain_inplace(res_ctx, ptx);
            tt += time_from(start);

            auto decrypted_ptx = decrypt(sk, res_ctx);
            vector<uint64_t> decoded_vec;
            ecd.decode(decrypted_ptx, decoded_vec);

            for(int i = 0; i < n/2; ++i)
                if(decoded_vec[i] != mult_mod(input[(i+i+1)%(n/2)], input[i]))
                        error("first half error\n");
            for(int i = n/2; i < n; ++i)
                if(decoded_vec[i] != mult_mod(input[(i+i+1)%(n/2)+n/2], input[i]))
                        error("second half error\n");
        }
    }
    std::cout << "rotation and multiply plain: " << tt/repeat/num_step << std::endl;

    int B = 1024;
    std::vector<bgv::Ciphertext> ctx_vec(B);
    ctx_vec[0] = ctx_copy;
    for(int i = 1; i < B; ++i) {
        ctx_vec[i] = ctx_vec[i-1];
        rotate_inplace(ctx_vec[i], 1, glks_);
    }

    repeat = 128;
    for(int j = 0; j < repeat; ++j) {
        std::vector<uint64_t> res_plain(n, 0ULL);
        bgv::Ciphertext ctx_res;
        for(int i = 0; i < B; ++i) {
            bgv::Ciphertext ctx_tmp;
            vector<u64> mult_input(n);
            rand_field_element(mult_input.data(), n);
            ecd.encode(mult_input, ptx);
            bgv::multiply_plain(ctx_vec[i], ptx, ctx_tmp);
            if(i == 0) ctx_res = ctx_tmp;
            else bgv::add_inplace(ctx_res, ctx_tmp);

            for(int k = 0; k < n/2; ++k)
                res_plain[k] = add_mod(res_plain[k], mult_mod(mult_input[k], input[(i+k)%(n/2)]));
            for(int k = n/2; k < n; ++k)
                res_plain[k] = add_mod(res_plain[k], mult_mod(mult_input[k], input[(i+k)%(n/2)+n/2]));
        }

        auto decrypted_ptx = decrypt(sk, ctx_res);
        vector<uint64_t> decoded_vec;
        ecd.decode(decrypted_ptx, decoded_vec);
        if(memcmp(decoded_vec.data(), res_plain.data(), n*sizeof(uint64_t)) != 0)
            error("wrong result\n");
    }
}


void test_rotation_multi() {
    uint64_t logn, n, rns_size, t;
    bgv::RlweRnsParams bgv_params = bgv::RlweRnsParams(13, std::vector<int>{59,59,59}, 59);
    logn = bgv_params.log_poly_len();
    n = 1<<logn;
    rns_size = bgv_params.rns_size();
    t = PR;
    bgv_params.set_plain_base_modulus(t);
    bgv_params.set_scheme_name(rlwe::rns::SchemeType::BGV); 

    bgv::Encoder ecd(logn, t);
    bgv::SecretKey sk = bgv::SecretKey(bgv_params);
    int num_step = 2048;
    vector<int> steps(num_step);
    for(int i = 1; i < num_step; ++i) steps[i-1] = i;
    auto start = clock_start();
    bgv::CustomGaloisKeySet glks(sk, steps);
    std::cout << "galois key set: " << time_from(start) << std::endl;

    bgv::Plaintext ptx(bgv_params, rns_size);
    vector<u64> input(n);
    for (size_t i = 0; i < n; ++i)
        input[i] = 951*n+87;
    ecd.encode(input, ptx);
    bgv::Ciphertext ctx = bgv::encrypt(sk, ptx);

    start = clock_start();
    bgv::MultiOutputAutomorphismCacher auto_cacher(ctx);
    std::cout << "auto morphism prep: " << time_from(start) << std::endl;

    int repeat = 16;
    double tt = 0.0;
    for(int j = 0; j < repeat; ++j) {
        for(int i = 0; i < num_step; ++i) {
            start = clock_start();
            auto result_ctx = auto_cacher.get_automorphism(
                    glks.permutation_tables_[steps[i]],
                    glks.glk_series[steps[i]]);
            bgv::multiply_plain_inplace(result_ctx, ptx);
            tt += time_from(start);

            auto decrypted_ptx = decrypt(sk, result_ctx);
            vector<uint64_t> decoded_vec;
            ecd.decode(decrypted_ptx, decoded_vec);

            for(int i = 0; i < n/2; ++i)
                if(decoded_vec[i] != mult_mod(input[(i+steps[i])%(n/2)], input[i]))
                        error("first half error\n");
            for(int i = n/2; i < n; ++i)
                if(decoded_vec[i] != mult_mod(input[(i+steps[i])%(n/2)+n/2], input[i]))
                        error("second half error\n");
        }
    }
    std::cout << "rotation and multiply plain: " << tt/repeat/num_step << std::endl;
}*/


int main(int argc, char **argv) {
    test_bgv();
    //test_rotation();

    return 0;
}
