#pragma once

#include "emp-tool/emp-tool.h"
#include "batch-zk/auth_he.h"
#include "batch-zk/lagrange.h"
#include "batch-zk/easy_com.h"
#include "batch-zk/input_gate_info.h"
#include "batch-zk/intermediate_info.h"
#include "batch-zk/mult_gate_info.h"

template<typename IO>
class AuthDual {
public:
    int party, num_batch[2], log_num_batch[2];
    uint64_t root[2];
    std::shared_ptr<AuthHe> auth_he;
    Lagrange lagrange[2];
    std::vector<std::stringstream*> ope_encrypted[3];
    std::vector<std::stringstream> ss_lag_basis;
    std::vector<std::vector<uint64_t>> ope_plain[3];

    std::vector<seal::prng_seed_type> public_seed;
    std::vector<seal::prng_seed_type> noise_seed;

    int cnt_buf[2];
    int pt_ope_array[2], pt_ope_val[2];
    uint64_t *lag_basis[2] = {nullptr, nullptr};
    uint64_t lag_basis_low_sum;

    std::stringstream ss_sk;
    char dig_sk[emp::Hash::DIGEST_SIZE];

    AuthDual(int party, int num_batch_, uint64_t root_) : party(party) {
        num_batch[0] = num_batch_;
        num_batch[1] = 2 * num_batch[0] - 1;
        log_num_batch[0] = (int)log2(num_batch[0]);
        log_num_batch[1] = log_num_batch[0] + 1;
        root[1] = root_;
        root[0] = mult_mod(root_, root_);

	auth_he = AuthHe::create(num_batch_);

	public_seed.resize(2);
	noise_seed.resize(2);
    }

    ~AuthDual() {
        for(int i = 0; i < 2; ++i) {
            if(lag_basis[i] != nullptr) delete[] lag_basis[i];
        }
    }

    // rotation
    void initPrv(IO *io, ThreadPool *pool, int threads) {
        std::stringstream ss_rot_key;
        recv(ss_rot_key, io);
#ifdef ZK_BENCHMARK
        auto start = clock_start();
#endif
        auth_he->rotationKeyLoad(ss_rot_key, log_num_batch, threads);
#ifdef ZK_BENCHMARK
        std::cout << " |- load rotation key: " << time_from(start) << std::endl;
#endif
        ss_lag_basis.resize(2);
#ifdef ZK_BENCHMARK
        start = clock_start();
#endif
        for(int i = 0; i < 2; ++i) {
            lagrange[i] = Lagrange(num_batch[i], log_num_batch[i], root[i]);
            lag_basis[i] = new uint64_t[num_batch[i]];
            ss_lag_basis[i].str("");
            recv(ss_lag_basis[i], io);
            auth_he->proverSetLagBasisCtx(ss_lag_basis[i],
                    log_num_batch[i], i, pool, threads);
        }
#ifdef ZK_BENCHMARK
        std::cout << " |- rotate encrypted lagrange basis: " << time_from(start) << std::endl;
#endif
        io->recv_data(dig_sk, emp::Hash::DIGEST_SIZE);
    }

    // rotation
    void initVrf(uint64_t lambda, IO *io, int threads) {
        uint64_t start_io = io->counter;
#ifdef ZK_BENCHMARK
        auto start = clock_start();
#endif
        std::stringstream ss_rot_key;
        auth_he->rotationKeySave(ss_rot_key, log_num_batch, threads);
#ifdef ZK_BENCHMARK 
        std::cout << " |- generate and save rotation key: " << time_from(start) << ", size: " << ss_rot_key.str().size() << std::endl;
#endif
        send(ss_rot_key, io);

	// random seed buffer
	uint64_t *seed_buf = new uint64_t[2*2*seal::prng_seed_uint64_count];
	PRG prg;
	prg.random_data(seed_buf, 2*2*seal::prng_seed_uint64_count*sizeof(uint64_t));
	for(int i = 0; i < 2*2*seal::prng_seed_uint64_count; ++i) {
	    seed_buf[i] = mod(seed_buf[i]);
	}

        for(int i = 0; i < 2; ++i) {
            std::stringstream ss;
            lagrange[i] = Lagrange(num_batch[i], log_num_batch[i], root[i]);
            lag_basis[i] = new uint64_t[num_batch[i]];
            lagrange[i].lagBasis(lag_basis[i], lambda);
#ifdef ZK_BENCHMARK
            auto start = clock_start();
#endif
	    memcpy(public_seed[i].data(), seed_buf+2*i*seal::prng_seed_uint64_count,
			    seal::prng_seed_uint64_count*sizeof(uint64_t));
	    memcpy(noise_seed[i].data(), seed_buf+(2*i+1)*seal::prng_seed_uint64_count,
			    seal::prng_seed_uint64_count*sizeof(uint64_t));
            auth_he->verifierEnc(ss, lag_basis[i], num_batch[i], log_num_batch[i], public_seed[i], noise_seed[i]);
#ifdef ZK_BENCHMARK
            std::cout << " |- encrypt lagrange basis: " << time_from(start) << std::endl;
#endif
            send(ss, io);
        }

	delete[] seed_buf;

        // compute sum of lag_basis_low
        lag_basis_low_sum = lag_basis[0][0];
        for(int i = 1; i < num_batch[0]; ++i)
            lag_basis_low_sum = add_mod(lag_basis_low_sum, lag_basis[0][i]);

        auth_he->verifierSk(ss_sk);
        EasyCommit::commit(dig_sk, ss_sk);
        io->send_data(dig_sk, emp::Hash::DIGEST_SIZE);
        io->flush();

        std::cout << "HE setup network usage (send rotation keys, ciphertexts, commitment to keys: " << (io->counter - start_io) << std::endl;
    }


    /*void initVrf(uint64_t lambda, IO *io, ThreadPool *pool, int threads) {
        for(int i = 0; i < 2; ++i) {
            std::vector<std::stringstream> ss;
#ifdef ZK_BENCHMARK
            auto start = clock_start();
#endif
            lagrange[i] = Lagrange(num_batch[i], log_num_batch[i], root[i]);
            lag_basis[i] = new uint64_t[num_batch[i]];
            lagrange[i].lagBasis(lag_basis[i], lambda);
            auth_he.verifierEnc(ss, lag_basis[i], num_batch[i], pool, threads, true);
#ifdef ZK_BENCHMARK
            std::cout << " |- compute and encrypt lagrange basis: " << time_from(start) << std::endl;
#endif
            send(ss, io);
        }
        // compute sum of lag_basis_low
        lag_basis_low_sum = lag_basis[0][0];
        for(int i = 1; i < num_batch[0]; ++i)
            lag_basis_low_sum = add_mod(lag_basis_low_sum, lag_basis[0][i]);

        auth_he.verifierSk(ss_sk);
        EasyCommit::commit(dig_sk, ss_sk);
        io->send_data(dig_sk, emp::Hash::DIGEST_SIZE);
        io->flush();
    }*/

    int pecComInput(std::shared_ptr<InputGateInfo> input_info,
            ThreadPool *pool, int thread_n, int index_array_start) {
        int he_input_ctx_n = input_info->pt_array_x;
        if(input_info->pt_wire_x > 0) he_input_ctx_n++;
        if(he_input_ctx_n == 0) return 0;

        if(he_input_ctx_n < thread_n) {
          ope_encrypted[2].resize(ope_encrypted[2].size()+he_input_ctx_n);
          for(int j = 0, k = index_array_start; j < he_input_ctx_n; ++j,++k) {
            ope_encrypted[2][k] = new std::stringstream;
            auth_he->proverCommitRot(*(ope_encrypted[2][k]),
                    input_info->input_val[j],
                    input_info->vole_rand_val[j],
                    num_batch[0], auth_he->n, pool, thread_n);
          }
          input_info->cleanTmpBuf();
          return he_input_ctx_n;
        }

        vector<future<void>> fut;

        ope_encrypted[2].resize(ope_encrypted[2].size()+he_input_ctx_n);
        int ctx_n_each_round = (he_input_ctx_n+thread_n-1) / thread_n;
        int start = 0, end = min(ctx_n_each_round, he_input_ctx_n);
        for(int i = 0; i < thread_n-1; ++i) {
            if(start >= he_input_ctx_n) break;
            fut.push_back(pool->enqueue([this, input_info, index_array_start, start, end]() {
                    for(int j = start, k = index_array_start+start; j < end; ++j,++k) {
                        ope_encrypted[2][k] = new std::stringstream;
                        auth_he->proverCommitRot(*(ope_encrypted[2][k]),
                                input_info->input_val[j],
                                input_info->vole_rand_val[j],
                                num_batch[0], auth_he->n);
                    }
            }));
            start = end;
            end = min(start+ctx_n_each_round, he_input_ctx_n);
        }
        if(start < he_input_ctx_n) {
            for(int j = start, k = index_array_start+start; j < end; ++j,++k) {
                ope_encrypted[2][k] = new std::stringstream;
                auth_he->proverCommitRot(*(ope_encrypted[2][k]),
                        input_info->input_val[j],
                        input_info->vole_rand_val[j],
                        num_batch[0], auth_he->n);
            }
        }
        for(auto &f : fut) f.get();
        input_info->cleanTmpBuf(); //  TODO do it now?

        fut.resize(0);

        return he_input_ctx_n;
    }

    // TODO: this is highly identical as the prior
    int pecComIntermediate(std::shared_ptr<IntermediateInfo> intermediate_info,
            ThreadPool *pool, int thread_n, int index_array_start) {
        int he_input_ctx_n = intermediate_info->pt_array_x;
        if(intermediate_info->pt_wire_x > 0) he_input_ctx_n++;
        if(he_input_ctx_n == 0) return 0;

        if(he_input_ctx_n < thread_n) {
          ope_encrypted[2].resize(ope_encrypted[2].size()+he_input_ctx_n);
          for(int j = 0, k = index_array_start; j < he_input_ctx_n; ++j,++k) {
            ope_encrypted[2][k] = new std::stringstream;
            auth_he->proverCommitRot(*(ope_encrypted[2][k]),
                    intermediate_info->input_val[j],
                    intermediate_info->vole_rand_val[j],
                    num_batch[0], auth_he->n, pool, thread_n);
          }
          intermediate_info->cleanTmpBuf();
          return he_input_ctx_n;
        }

        vector<future<void>> fut;

        ope_encrypted[2].resize(ope_encrypted[2].size()+he_input_ctx_n);
        int ctx_n_each_round = (he_input_ctx_n+thread_n-1) / thread_n;
        int start = 0, end = min(ctx_n_each_round, he_input_ctx_n);
        for(int i = 0; i < thread_n-1; ++i) {
            if(start >= he_input_ctx_n) break;
            fut.push_back(pool->enqueue([this, intermediate_info, index_array_start, start, end]() {
                    for(int j = start, k = index_array_start+start; j < end; ++j,++k) {
                        ope_encrypted[2][k] = new std::stringstream;
                        auth_he->proverCommitRot(*(ope_encrypted[2][k]),
                                intermediate_info->input_val[j],
                                intermediate_info->vole_rand_val[j],
                                num_batch[0], auth_he->n);
                    }
            }));
            start = end;
            end = min(start+ctx_n_each_round, he_input_ctx_n);
        }
        if(start < he_input_ctx_n) {
            for(int j = start, k = index_array_start+start; j < end; ++j,++k) {
                ope_encrypted[2][k] = new std::stringstream;
                auth_he->proverCommitRot(*(ope_encrypted[2][k]),
                        intermediate_info->input_val[j],
                        intermediate_info->vole_rand_val[j],
                        num_batch[0], auth_he->n);
            }
        }
        for(auto &f : fut) f.get();
        intermediate_info->cleanTmpBuf(); //  TODO do it now?

        fut.resize(0);

        return he_input_ctx_n;
    }

    int pecComMult(char *commitments, std::shared_ptr<MultGateInfo> mult_info,
            ThreadPool *pool, int thread_n, int index_array_start) {
        int he_mult_ctx_n = mult_info->pt_array_x;
        if(mult_info->pt_wire_x > 0) he_mult_ctx_n++;
        if(he_mult_ctx_n == 0) return 0;

        // the internal multi-threading cause error
        // not sure whether that's because Seal doesn't support it
        if(he_mult_ctx_n < thread_n) {
          ope_encrypted[0].resize(ope_encrypted[0].size()+he_mult_ctx_n);
          ope_encrypted[1].resize(ope_encrypted[1].size()+he_mult_ctx_n);
          uint64_t *rand_pts[2];
          std::stringstream *sso[2];
          for(int j = 0, k = index_array_start; j < he_mult_ctx_n; ++j,++k) {
            ope_encrypted[0][k] = new std::stringstream;
            ope_encrypted[1][k] = new std::stringstream;
            rand_pts[0] = mult_info->vole_rand_val_low[j];
            rand_pts[1] = mult_info->vole_rand_val_high[j];
            sso[0] = ope_encrypted[0][k];
            sso[1] = ope_encrypted[1][k];
            auth_he->proverCommitRot(sso,
                                mult_info->out[j], rand_pts,
                                num_batch, auth_he->n, pool, thread_n);
          }
          mult_info->cleanTmpBuf();
          EasyCommit::commit(commitments, ope_encrypted[0], index_array_start, index_array_start+he_mult_ctx_n);
          EasyCommit::commit(commitments+emp::Hash::DIGEST_SIZE, ope_encrypted[1], index_array_start, index_array_start+he_mult_ctx_n);
          return he_mult_ctx_n;
        }

        vector<future<void>> fut;

        ope_encrypted[0].resize(ope_encrypted[0].size()+he_mult_ctx_n);
        ope_encrypted[1].resize(ope_encrypted[1].size()+he_mult_ctx_n);
        int ctx_n_each_round = (he_mult_ctx_n+thread_n-1) / thread_n;
        int start = 0, end = min(ctx_n_each_round, he_mult_ctx_n);
        for(int i = 0; i < thread_n-1; ++i) {
            if(start >= he_mult_ctx_n) break;
            fut.push_back(pool->enqueue([this, mult_info, index_array_start, start, end]() {
                    uint64_t *rand_pts[2];
                    std::stringstream *sso[2];
                    for(int j = start, k = index_array_start+start; j < end; ++j, ++k) {
                        ope_encrypted[0][k] = new std::stringstream;
                        ope_encrypted[1][k] = new std::stringstream;
                        rand_pts[0] = mult_info->vole_rand_val_low[j];
                        rand_pts[1] = mult_info->vole_rand_val_high[j];
                        sso[0] = ope_encrypted[0][k];
                        sso[1] = ope_encrypted[1][k];
                        auth_he->proverCommitRot(sso,
                                mult_info->out[j], rand_pts,
                                num_batch, auth_he->n);
                    }
            }));
            start = end;
            end = min(start+ctx_n_each_round, he_mult_ctx_n);
        }
        if(start < he_mult_ctx_n) {
            uint64_t *rand_pts[2];
            std::stringstream *sso[2];
            for(int j = start, k = index_array_start+start; j < end; ++j, k++) {
                ope_encrypted[0][k] = new std::stringstream;
                ope_encrypted[1][k] = new std::stringstream;
                rand_pts[0] = mult_info->vole_rand_val_low[j];
                rand_pts[1] = mult_info->vole_rand_val_high[j];
                sso[0] = ope_encrypted[0][k];
                sso[1] = ope_encrypted[1][k];
                auth_he->proverCommitRot(sso,
                        mult_info->out[j], rand_pts,
                        num_batch, auth_he->n);
            }
        }
        for(auto &f : fut) f.get();

        mult_info->cleanTmpBuf();

        fut.resize(0);

        EasyCommit::commit(commitments, ope_encrypted[0], index_array_start, index_array_start+he_mult_ctx_n);
        EasyCommit::commit(commitments+emp::Hash::DIGEST_SIZE, ope_encrypted[1], index_array_start, index_array_start+he_mult_ctx_n);

        return he_mult_ctx_n;
    }

    // open to the commitments to ciphertexts
    void pecComOpenPrv(IO *io, uint64_t &lambda, ThreadPool *pool, int threads) {
        int sz;
        char dig[emp::Hash::DIGEST_SIZE];

#ifdef ZK_BENCHMARK
        auto start = clock_start();
#endif
        // sends the commitment of evaluated HE ciphertexts
        EasyCommit::commit(dig, ope_encrypted[2]);
        io->send_data(dig, emp::Hash::DIGEST_SIZE);
        io->flush();
#ifdef ZK_BENCHMARK
        std::cout << "  |- hash ciphertext: " << time_from(start) << std::endl;
#endif

        // receives lambda
        io->recv_data(&lambda, sizeof(uint64_t));

	// receives noise seed
	recv(public_seed[0], io);
	recv(public_seed[1], io);
	recv(noise_seed[0], io);
	recv(noise_seed[1], io);

        // receives HE secret key
        int sz_sk;
        io->recv_data(&sz_sk, sizeof(int));
        char *str_sk = new char[sz_sk+1];
        io->recv_data(str_sk, sz_sk);
        std::string str(str_sk, sz_sk);
        delete[] str_sk;
        ss_sk << str;
        EasyCommit::commit(dig, ss_sk);
        if(memcmp(dig, dig_sk, emp::Hash::DIGEST_SIZE) != 0)
            std::cout << "secret key is not consistent with commitment" << std::endl;
        auth_he->sk.load(auth_he->bgv_params, ss_sk); // TODO not sure if is correct
        //auth_he.proverSk(ss_sk);

        // re-encrypt same data using seed and secret key
        // compare them with ctx received earlier
        for(int j = 0; j < 2; ++j) {
#ifdef ZK_BENCHMARK
            start = clock_start();
#endif
            std::stringstream ss;
            lagrange[j].lagBasis(lag_basis[j], lambda);
            auth_he->verifierEnc(ss, lag_basis[j], num_batch[j], log_num_batch[j], public_seed[j], noise_seed[j]);
            if(ss.str().size() != ss_lag_basis[j].str().size())
                std::cout << "he ciphertext size error" << std::endl;
            auto size = ss.str().size();
            if(memcmp(ss.str().c_str(), ss_lag_basis[j].str().c_str(), size) != 0)
                std::cout << "[error] he ciphertext not consistent with seed and sk" << std::endl;
            ss_lag_basis[j].str("");
#ifdef ZK_BENCHMARK
            std::cout << "  |- check ciphertext: " << time_from(start) << std::endl;
#endif

            // send evaluated ciphertexts
#ifdef ZK_BENCHMARK
            start = clock_start();
#endif
            sz = ope_encrypted[j].size();
            io->send_data(&sz, sizeof(int));
            if(sz != 0)
                send(ope_encrypted[j], io); // TODO compress
            io->flush();
#ifdef ZK_BENCHMARK
            std::cout << "  |- send ciphertext: " << time_from(start) << std::endl;
#endif
        }

        // send evaluated ciphertexts
#ifdef ZK_BENCHMARK
        start = clock_start();
#endif
        sz = ope_encrypted[2].size();
        io->send_data(&sz, sizeof(int));
        if(sz != 0)
            send(ope_encrypted[2], io); // TODO compress
        io->flush();
#ifdef ZK_BENCHMARK
        std::cout << "  |- send ciphertext: " << time_from(start) << std::endl;
#endif
    }

    void pecComOpenVrf(IO *io, uint64_t &lambda,
            std::vector<char*> &vrf_commitments,
            ThreadPool *pool, int threads) {
        int sz;
        char dig[emp::Hash::DIGEST_SIZE];
        // receive commitment of evaluated HE ciphertexts
        io->recv_data(dig, emp::Hash::DIGEST_SIZE);

	// send lambda
        io->send_data(&lambda, sizeof(uint64_t));

	// send noise seed
	send(public_seed[0], io);
	send(public_seed[1], io);
	send(noise_seed[0], io);
	send(noise_seed[1], io);
	
	// send bgv sk
        int sz_sk = ss_sk.str().size();
        io->send_data(&sz_sk, sizeof(int));
        io->send_data(ss_sk.str().c_str(), sz_sk);
        io->flush();

        // receive evaluated ciphertexts, verify commitments
        for(int j = 0; j < 3; ++j) {
#ifdef ZK_BENCHMARK
            auto start = clock_start();
#endif
            io->recv_data(&sz, sizeof(int));
            for(int i = 0; i < sz; ++i)
                ope_encrypted[j].push_back(new std::stringstream);
            if(sz != 0) {
                recv(ope_encrypted[j], io);
#ifdef ZK_BENCHMARK
                std::cout << "  |- receive ciphertext: " << time_from(start) << std::endl;
                start = clock_start();
#endif
                pecOpen(ope_plain[j], sz, j, pool, threads);
#ifdef ZK_BENCHMARK
                std::cout << "  |- decrypt ciphertext: " << time_from(start) << std::endl;
#endif
            }
        }

#ifdef ZK_BENCHMARK
        auto start = clock_start();
#endif
        char dig2[emp::Hash::DIGEST_SIZE];
        EasyCommit::commit(dig2, ope_encrypted[2]);
        if(memcmp(dig, dig2, emp::Hash::DIGEST_SIZE) != 0)
            error("prover break commitments (input)\n");
        int batch_index_start = 0;
        for(int i = 0; i < vrf_commitments.size(); ++i) {
            for(int j = 0; j < 2; ++j) {
                EasyCommit::commit(dig2, ope_encrypted[j], batch_index_start, min((int)(ope_encrypted[j].size()), batch_index_start+array_batch_limit));
                if(memcmp(vrf_commitments[i]+j*emp::Hash::DIGEST_SIZE, dig2, emp::Hash::DIGEST_SIZE) != 0)
                    error("prover break commitments (mult)\n");
            }
            batch_index_start += array_batch_limit;
        }
#ifdef ZK_BENCHMARK
        std::cout << "  |- check ciphertext commitment: " << time_from(start) << std::endl;
#endif

        for(int j = 0; j < 3; ++j) {
            // destroy ope_encrypted
            for(int i = 0; i < ope_encrypted[j].size(); ++i) {
                ope_encrypted[j][i]->str(""); // TODO correct?
                delete ope_encrypted[j][i];
            }
            ope_encrypted[j].resize(0);
        }

        pt_ope_array[0] = pt_ope_array[1] = 0;
        pt_ope_val[0] = pt_ope_val[1] = 0;
    }

    void pecOpen(std::vector<std::vector<uint64_t>> &ope_val,
            int num_ope, int index, ThreadPool *pool, int threads) {
        ope_val.resize(num_ope);

        vector<future<void>> fut;

        int ctx_n_each_thread = (num_ope+threads-1) / threads;
        int start = 0, end = min(ctx_n_each_thread, num_ope);
        for(int j = 0; j < threads-1; ++j) {
            if(start >= num_ope) {start = num_ope; end = num_ope; break;}
            fut.push_back(pool->enqueue([this, &ope_val, index, start, end](){
                for(int i = start; i < end; ++i)
                    auth_he->verifierDecrypt(ope_val[i], *ope_encrypted[index][i]);
            }));
            start = end;
            end = min(start+ctx_n_each_thread, num_ope);
        }
        for(int i = start; i < end; ++i)
            auth_he->verifierDecrypt(ope_val[i], *ope_encrypted[index][i]);

        for(auto &f : fut) f.get();
    }

    void nextPec(uint64_t &pec_low, uint64_t &pec_high) {
        pec_low = ope_plain[0][pt_ope_array[0]][pt_ope_val[0]];
        pec_high = ope_plain[1][pt_ope_array[0]][pt_ope_val[0]];
        pt_ope_val[0]++;
        if(pt_ope_val[0] == ope_plain[0][pt_ope_array[0]].size()) {
            pt_ope_array[0]++;
            pt_ope_val[0] = 0;
        }
    }

    void nextPec(uint64_t &pec) {
        pec = ope_plain[2][pt_ope_array[1]][pt_ope_val[1]];
        pt_ope_val[1]++;
        if(pt_ope_val[1] == ope_plain[2][pt_ope_array[1]].size()) {
            pt_ope_array[1]++;
            pt_ope_val[1] = 0;
        }
    }

    void send(std::stringstream &ss, IO *io) {
        int len_msg = ss.str().length();
        io->send_data(&len_msg, sizeof(int));
        io->send_data(ss.str().c_str(), len_msg);
    }

    void send(std::vector<std::stringstream> &ss, IO *io) {
        for(int i = 0; i < ss.size(); ++i) {
            int len_msg = ss[i].str().length();
            io->send_data(&len_msg, sizeof(int));
            io->send_data(ss[i].str().c_str(), len_msg);
        }
    }

    void send(std::vector<std::stringstream*> &ss, IO *io) {
        for(int i = 0; i < ss.size(); ++i) {
            int len_msg = ss[i]->str().length();
            io->send_data(&len_msg, sizeof(int));
            io->send_data(ss[i]->str().c_str(), len_msg);
        }
    }

    void send(seal::prng_seed_type &seed, IO *io) {
        io->send_data(seed.data(), seal::prng_seed_uint64_count*sizeof(uint64_t));
    }

    void recv(std::stringstream &ss, IO *io) {
        int len_msg = 0;
        io->recv_data(&len_msg, sizeof(int));
        char *msg = new char[len_msg+1];
        io->recv_data(msg, len_msg);
        std::string str(msg, len_msg);
        ss << str;
        delete[] msg;
    }

    void recv(std::vector<std::stringstream> &ss, IO *io) {
        int len_msg = 0;
        for(int i = 0; i < ss.size(); ++i) {
            io->recv_data(&len_msg, sizeof(int));
            char *msg = new char[len_msg+1];
            io->recv_data(msg, len_msg);
            std::string str(msg, len_msg);
            ss[i] << str;
            delete[] msg;
        }
    }

    void recv(std::vector<std::stringstream*> &ss, IO *io) {
        int len_msg = 0;
        for(int i = 0; i < ss.size(); ++i) {
            io->recv_data(&len_msg, sizeof(int));
            char *msg = new char[len_msg+1];
            io->recv_data(msg, len_msg);
            std::string str(msg, len_msg);
            *ss[i] << str;
            delete[] msg;
        }
    }

    void recv(seal::prng_seed_type &seed, IO *io) {
        io->recv_data(seed.data(), seal::prng_seed_uint64_count*sizeof(uint64_t));
    }
};
