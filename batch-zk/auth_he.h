#pragma once

#include <assert.h>
#include <memory>
#include "seal/seal.h"
#include "seal_patch.h"
#include "vole/vole.h"

class AuthHe {
public:
    seal::EncryptionParameters bgv_params;
    
    seal::SecretKey sk;
    
    std::vector<std::array<uint64_t, 4>> seed;
    
    uint64_t logn, n, rns_size, t;
    
    std::vector<seal::Ciphertext> lag_basis_ctx[2];
    
    seal::GaloisKeys rot_key;

    seal::SEALContext bgv_context;

    std::shared_ptr<seal::KeyGenerator> kg_ptr;

    std::shared_ptr<seal::BatchEncoder> ecd_ptr;

    std::shared_ptr<seal::EncryptorExtended> enc_ptr;

    std::shared_ptr<seal::Decryptor> dec_ptr;

    std::shared_ptr<seal::Evaluator> eval_ptr;

    AuthHe(const seal::EncryptionParameters &_bgv_params, 
           seal::SEALContext &&_bgv_context)
    : bgv_params(_bgv_params), bgv_context(std::move(_bgv_context)) {
        n = bgv_params.poly_modulus_degree();
        logn = log2((double)n) + 0.5;
        t = PR;
        rns_size = bgv_params.coeff_modulus().size();
        assert(rns_size == 3);

        kg_ptr = std::make_shared<seal::KeyGenerator>(bgv_context);
        sk = kg_ptr->secret_key();

        ecd_ptr = std::make_shared<seal::BatchEncoder>(bgv_context);
        enc_ptr = std::make_shared<seal::EncryptorExtended>(bgv_context, sk);
        dec_ptr = std::make_shared<seal::Decryptor>(bgv_context, sk);
        eval_ptr = std::make_shared<seal::Evaluator>(bgv_context);
    }
    
    static std::shared_ptr<AuthHe> create(int batch_sz) {
        auto n = 8192;
        if(batch_sz > 2048) {
          n = batch_sz * 4;
        }
        auto _bgv_params = seal::EncryptionParameters(seal::scheme_type::bgv);
        _bgv_params.set_plain_modulus(PR);
        _bgv_params.set_poly_modulus_degree(n);
        _bgv_params.set_coeff_modulus(seal::CoeffModulus::Create(n, std::vector<int>{54, 54, 55, 55}));
        assert(_bgv_params.coeff_modulus()[0].value() != PR && 
               _bgv_params.coeff_modulus()[1].value() != PR && 
               _bgv_params.coeff_modulus()[2].value() != PR && 
               _bgv_params.coeff_modulus()[3].value() != PR);

        seal::SEALContext _bgv_context(_bgv_params);

        return make_shared<AuthHe>(_bgv_params, std::move(_bgv_context));
    }

    ~AuthHe() {

    }

    void rotationKeySave(std::stringstream &ss, int *log_num_batch, int threads) {
        std::vector<int> steps{1};
        if(threads != 1) {
            if((1<<log_num_batch[0]) != threads)
                steps.push_back((1<<log_num_batch[0])/threads);
            if((1<<log_num_batch[1]) != threads)
                steps.push_back((1<<log_num_batch[1])/threads);
        }
        kg_ptr->create_galois_keys(steps, rot_key);
        ss.str("");
        rot_key.save(ss);
    }

    void rotationKeyLoad(std::stringstream &ss, int *log_num_batch, int threads) {
        rot_key.load(bgv_context, ss);
    }

    // rotation
    void verifierEnc(std::stringstream &ss,
            uint64_t *lag_basis, int len, int log_len_ceil, 
            const seal::prng_seed_type &public_seed, const seal::prng_seed_type &noise_seed) {
        seal::Plaintext ptx;
        std::vector<uint64_t> plain(n);
        int k = 0;
        int block_sz = 1 << log_len_ceil;
        for(int i = 0; i < n/block_sz; ++i) {
            for(int j = 0; j < len; ++j)
                plain[k++] = lag_basis[j];
            for(int j = len; j < block_sz; ++j)
                plain[k++] = 0ULL;
        }
        ecd_ptr->encode(plain, ptx);
        seal::Ciphertext ctx;
        enc_ptr->encrypt_symmetric(bgv_context, sk, ptx, public_seed, noise_seed, ctx);
        ss.str("");
        ctx.save(ss);
    }

    std::vector<seal::Ciphertext> encrypt_many_with_seed(
        const std::vector<seal::Plaintext> &ptxts, 
        const std::array<uint64_t, 4> &bootstrap_pub_seed, 
        const std::array<uint64_t, 4> &bootstrap_noise_seed) 
    {
        auto n_pt = ptxts.size();
        std::vector<seal::Ciphertext> ctxts(n_pt);
        for (size_t i = 0; i < n_pt; i++) {
            std::array<uint64_t, 8> curr_public_seed;
            std::array<uint64_t, 8> curr_noise_seed;
            memcpy((void *)bootstrap_pub_seed.cbegin(), curr_public_seed.data(), 32);
            memcpy((void *)bootstrap_noise_seed.cbegin(), curr_noise_seed.data(), 32);
            curr_public_seed[4] = i;
            curr_public_seed[5] = curr_public_seed[6] = curr_public_seed[7] = 0;
            curr_noise_seed[4] = i;
            curr_noise_seed[5] = curr_noise_seed[6] = curr_noise_seed[7] = 0;

            enc_ptr->encrypt_symmetric(bgv_context, sk, ptxts[i], curr_public_seed, 
                curr_noise_seed, ctxts[i]);
        }

        return ctxts;
    }

    // rotation
    void proverSetLagBasisCtx(std::stringstream &ssi,
            int log_len_ceil, int index, ThreadPool *pool, int threads) {
        int vec_len = 1 << log_len_ceil;
        int block_sz = vec_len / threads;
        lag_basis_ctx[index].resize(vec_len);
        std::vector<seal::Ciphertext> ctx(threads);
        ctx[0].load(bgv_context, ssi);
        lag_basis_ctx[index][0] = ctx[0];

        for(int i = 1; i < threads; ++i) {
            ctx[i] = ctx[i-1];
            eval_ptr->rotate_rows_inplace(ctx[i], block_sz, rot_key);
            lag_basis_ctx[index][i] = ctx[i];
        }

        vector<future<void>> fut;
        int ctx_n_each_thread = block_sz;
        int start = 0, end = min(ctx_n_each_thread, vec_len);
        for(int j = 0; j < threads-1; ++j) {
            if(start >= vec_len) {start = end = vec_len; break;}
            fut.push_back(pool->enqueue([this, &ctx, j, start, end, index]() {
                lag_basis_ctx[index][start] = ctx[j];
                for(int i = start+1; i < end; ++i) {
                    eval_ptr->rotate_rows_inplace(ctx[j], 1, rot_key);
                    lag_basis_ctx[index][i] = ctx[j];
                }
            }));
            start = end;
            end = min(start + ctx_n_each_thread, vec_len);
        }
        end = vec_len;
        lag_basis_ctx[index][start] = ctx[threads-1];
        for(int i = start+1; i < end; ++i) {
            eval_ptr->rotate_rows_inplace(ctx[threads-1], 1, rot_key);
            lag_basis_ctx[index][i] = ctx[threads-1];
        }

        for(auto &f : fut) f.get();
    }

    // with rotation
    void proverCommitRot(std::stringstream &sso,
            uint64_t *wire_val, uint64_t *mask, int num_batch, int num_wire) { 
        seal::Plaintext ptx;
        seal::Ciphertext ctx_res;
        seal::Ciphertext ctx;
        std::vector<uint64_t> plain(n);

        for(int i = 0; i < num_batch; ++i) {
            for(int j = 0; j < num_wire; ++j)
                plain[j] = wire_val[j*num_batch+(i+j)%num_batch];
            ecd_ptr->encode(plain, ptx);
            eval_ptr->multiply_plain(lag_basis_ctx[0][i], ptx, ctx);
            if(i == 0) ctx_res = ctx;
            else eval_ptr->add_inplace(ctx_res, ctx);
        }
        for(auto j = 0; j < num_wire; ++j)
            plain[j] = mask[j];
        ecd_ptr->encode(plain, ptx);
        eval_ptr->sub_plain_inplace(ctx_res, ptx);

        sso.str("");
        ctx_res.save(sso);
    }

    // with rotation, with multi-thread
    void proverCommitRot(std::stringstream &sso,
            uint64_t *wire_val, uint64_t *mask, int num_batch, int num_wire,
            ThreadPool *pool, int thread) { 
        seal::Plaintext ptx;
        seal::Ciphertext ctx_res;
        seal::Ciphertext ctx;
        std::vector<uint64_t> plain(n);

        vector<future<void>> fut;
        int num_ops_per_thread = (num_batch + thread - 1) / thread;
        int start = 0, end = num_ops_per_thread;
        int thread_usage = 0;

        std::vector<seal::Ciphertext> ctx_res_buf(thread-1);
        for(int th = 0; th < thread-1; ++th) {
          if(start >= num_batch) break;
          thread_usage++;
          fut.push_back(pool->enqueue([this, th, start, end, wire_val, num_wire,
                                      num_batch, &ctx_res_buf]() {
            std::vector<uint64_t> plain(n);
            seal::Plaintext ptx;
            seal::Ciphertext ctx;
            for(int i = start; i < end; ++i) {
                for(int j = 0; j < num_wire; ++j)
                    plain[j] = wire_val[j*num_batch+(i+j)%num_batch];
                ecd_ptr->encode(plain, ptx);
                eval_ptr->multiply_plain(lag_basis_ctx[0][i], ptx, ctx);
                if(i == start) ctx_res_buf[th] = ctx;
                else eval_ptr->add_inplace(ctx_res_buf[th], ctx);
            }
          }));
          start = end;
          end += num_ops_per_thread;
          if(end > num_batch) end = num_batch;
        }
        end = num_batch;
        for(int i = start; i < end; ++i) {
            for(int j = 0; j < num_wire; ++j)
                plain[j] = wire_val[j*num_batch+(i+j)%num_batch];
            ecd_ptr->encode(plain, ptx);
            eval_ptr->multiply_plain(lag_basis_ctx[0][i], ptx, ctx);
            if(i == start) ctx_res = ctx;
            else eval_ptr->add_inplace(ctx_res, ctx);
        }
        for(auto &f : fut) f.get();
    
        for(int i = 0; i < thread_usage; ++i) {
          eval_ptr->add_inplace(ctx_res, ctx_res_buf[i]);
        }

        fut.resize(0);

        for(auto j = 0; j < num_wire; ++j)
            plain[j] = mask[j];
        ecd_ptr->encode(plain, ptx);
        eval_ptr->sub_plain_inplace(ctx_res, ptx);

        sso.str("");
        ctx_res.save(sso);
    }

    // with rotation
    void proverCommitRot(std::stringstream* sso[2],
            uint64_t *wire_val, uint64_t *mask[2],
            int num_batch[2], int num_wire) { 
        seal::Plaintext ptx;
        seal::Ciphertext ctx_res[2];
        seal::Ciphertext ctx[2];
        std::vector<uint64_t> plain(n);

        int block_sz = num_batch[1] + 1;
        if(lag_basis_ctx[1].size() != block_sz)
            error("wrong input batch size\n");

        for(int i = 0; i < num_batch[0]; ++i) {
            int k = 0;
            for(int l = 0; l < num_wire/num_batch[0]; ++l) {
                for(int j = 0; j < num_batch[0]; ++j) {
                    int offset = i + j;
                    if(offset >= num_batch[0]) offset -= num_batch[0];
                    plain[k] = wire_val[k*num_batch[1]+offset];
                    k++;
                }
            }
            ecd_ptr->encode(plain, ptx);
            eval_ptr->multiply_plain(lag_basis_ctx[0][i], ptx, ctx[0]);
            if(i == 0) ctx_res[0] = ctx[0];
            else eval_ptr->add_inplace(ctx_res[0], ctx[0]);
        }
        for(int i = 0; i < block_sz; ++i) { 
            int k = 0;
            for(int l = 0; l < num_wire/block_sz; ++l) {
                for(int j = 0; j < block_sz; ++j) {
                    int offset = i+j;
                    if(offset >= block_sz) offset -= block_sz;
                    if(offset == num_batch[1]) plain[k] = 0ULL;
                    else plain[k] = wire_val[k*num_batch[1]+offset];
                    k++;
                }
            }
            ecd_ptr->encode(plain, ptx);
            eval_ptr->multiply_plain(lag_basis_ctx[1][i], ptx, ctx[1]);
            if(i == 0) ctx_res[1] = ctx[1];
            else eval_ptr->add_inplace(ctx_res[1], ctx[1]);
        }
        for(int i = 0; i < 2; ++i) {
            for(auto j = 0; j < num_wire; ++j)
                plain[j] = mask[i][j];
            ecd_ptr->encode(plain, ptx);
            eval_ptr->sub_plain_inplace(ctx_res[i], ptx);
            sso[i]->str("");
            ctx_res[i].save(*(sso[i]));
        }
    }

    // with rotation, multi-thread
    void proverCommitRot(std::stringstream* sso[2],
            uint64_t *wire_val, uint64_t *mask[2],
            int num_batch[2], int num_wire,
            ThreadPool *pool, int thread) { 
        seal::Plaintext ptx;
        std::vector<uint64_t> plain(n);
        seal::Ciphertext ctx_res[2];
        seal::Ciphertext ctx;

        int block_sz = num_batch[1] + 1;
        if(lag_basis_ctx[1].size() != block_sz)
            error("wrong input batch size\n");

        vector<future<void>> fut;
        int num_ops_per_thread = (num_batch[0] + thread - 1) / thread;
        int start = 0, end = num_ops_per_thread;
        int thread_usage = 0;

        std::vector<seal::Ciphertext> ctx_res_buf(thread-1);
        for(int th = 0; th < thread-1; ++th) {
          if(start >= num_batch[0]) break;
          thread_usage++;
          fut.push_back(pool->enqueue([this, th, start, end, wire_val, num_wire,
                                      num_batch, &ctx_res_buf]() {
            seal::Plaintext ptx;
            std::vector<uint64_t> plain(n);
            seal::Ciphertext ctx;
            for(int i = start; i < end; ++i) {
              int k = 0;
              for(int l = 0; l < num_wire/num_batch[0]; ++l) {
                  for(int j = 0; j < num_batch[0]; ++j) {
                      int offset = i + j;
                      if(offset >= num_batch[0]) offset -= num_batch[0];
                      plain[k] = wire_val[k*num_batch[1]+offset];
                      k++;
                  }
              }
              ecd_ptr->encode(plain, ptx);
              eval_ptr->multiply_plain(lag_basis_ctx[0][i], ptx, ctx);
              if(i == start) ctx_res_buf[th] = ctx;
              else eval_ptr->add_inplace(ctx_res_buf[th], ctx);
            }
          }));
          start = end;
          end += num_ops_per_thread;
          if(end > num_batch[0]) end = num_batch[0];
        }
        end = num_batch[0];
        for(int i = start; i < end; ++i) {
            int k = 0;
            for(int l = 0; l < num_wire/num_batch[0]; ++l) {
                for(int j = 0; j < num_batch[0]; ++j) {
                    int offset = i + j;
                    if(offset >= num_batch[0]) offset -= num_batch[0];
                    plain[k] = wire_val[k*num_batch[1]+offset];
                    k++;
                }
            }
            ecd_ptr->encode(plain, ptx);
            eval_ptr->multiply_plain(lag_basis_ctx[0][i], ptx, ctx);
            if(i == start) ctx_res[0] = ctx;
            else eval_ptr->add_inplace(ctx_res[0], ctx);
        }
        for(auto &f : fut) f.get();

    
        for(int i = 0; i < thread_usage; ++i) {
          eval_ptr->add_inplace(ctx_res[0], ctx_res_buf[i]);
        }

        fut.resize(0);

    
        num_ops_per_thread = (block_sz + thread - 1) / thread;
        start = 0, end = num_ops_per_thread;
        thread_usage = 0;
        for(int th = 0; th < thread-1; ++th) {
          if(start >= block_sz) break;
          thread_usage++;
          fut.push_back(pool->enqueue([this, th, start, end, block_sz, wire_val,
                                      num_wire, num_batch, &ctx_res_buf]() {
            seal::Plaintext ptx;
            std::vector<uint64_t> plain(n);
            seal::Ciphertext ctx;
            for(int i = start; i < end; ++i) { 
                int k = 0;
                for(int l = 0; l < num_wire/block_sz; ++l) {
                    for(int j = 0; j < block_sz; ++j) {
                        int offset = i+j;
                        if(offset >= block_sz) offset -= block_sz;
                        if(offset == num_batch[1]) plain[k] = 0ULL;
                        else plain[k] = wire_val[k*num_batch[1]+offset];
                        k++;
                    }
                }
                ecd_ptr->encode(plain, ptx);
                eval_ptr->multiply_plain(lag_basis_ctx[1][i], ptx, ctx);
                if(i == start) ctx_res_buf[th] = ctx;
                else eval_ptr->add_inplace(ctx_res_buf[th], ctx);
            }
          }));
          start = end;
          end += num_ops_per_thread;
          if(end > block_sz) end = block_sz;
        }
        end = block_sz;
        for(int i = start; i < end; ++i) { 
            int k = 0;
            for(int l = 0; l < num_wire/block_sz; ++l) {
                for(int j = 0; j < block_sz; ++j) {
                    int offset = i+j;
                    if(offset >= block_sz) offset -= block_sz;
                    if(offset == num_batch[1]) plain[k] = 0ULL;
                    else plain[k] = wire_val[k*num_batch[1]+offset];
                    k++;
                }
            }
            ecd_ptr->encode(plain, ptx);
            eval_ptr->multiply_plain(lag_basis_ctx[1][i], ptx, ctx);
            if(i == start) ctx_res[1] = ctx;
            else eval_ptr->add_inplace(ctx_res[1], ctx);
        }

        for(auto &f : fut) f.get();
        fut.clear();

        for(int i = 0; i < thread_usage; ++i) {
          eval_ptr->add_inplace(ctx_res[1], ctx_res_buf[i]);
        }

        for(int i = 0; i < 2; ++i) {
            for(auto j = 0; j < num_wire; ++j)
                plain[j] = mask[i][j];
            ecd_ptr->encode(plain, ptx);
            eval_ptr->sub_plain_inplace(ctx_res[i], ptx);
            sso[i]->str("");
            ctx_res[i].save(*(sso[i]));
        }
    }


    void verifierSk(std::stringstream &sso) {
        sso.str("");
        sk.save(sso);
    }

    void proverSk(std::stringstream &ssi) {
        sk.load(bgv_context, ssi);
    }

    void verifierDecrypt(std::vector<uint64_t> &plain,
            std::stringstream &ssi) {
        seal::Plaintext ptx;
        seal::Ciphertext ctx;
        ctx.load(bgv_context, ssi);
        dec_ptr->decrypt(ctx, ptx);
        ecd_ptr->decode(ptx, plain);
    }
};
