#pragma once

#include <vector>
#include "emp-tool/emp-tool.h"
#include "vole/vole.h"
#include "batch-zk/auth_dual.h"
#include "batch-zk/vole_buffer.h"
#include "batch-zk/input_gate_info.h"
#include "batch-zk/mult_gate_info.h"
#include "batch-zk/polynomial_operation.h"

template<typename IO>
class ZKBatchCircuitExec {
public:
    ZKBatchCircuitExec(int party, int num_batch, int threads, IO **ios)
        : party(party), num_batch(num_batch), threads(threads), ios(ios) {
        //if(num_batch > 2048) error("batch size > 2048 not supported\n");
        std::cout << "field size: " << PR << std::endl;
        log_num_batch = (int)log2((double)num_batch + 0.5);
        std::cout << "number of batch: " << num_batch << ", log(num_batch): " << log_num_batch << std::endl;

        int num_he_ctx_slot = 8192;
        if(num_batch > 2048)
          num_he_ctx_slot = num_batch * 4;

        mult_info = std::make_shared<MultGateInfo>(party, num_batch-1, threads, num_he_ctx_slot);
        uint64_t root_of_unity = mult_info->seal_ntt_table_ptr->get_root();
        std::cout << "root of unity: " << root_of_unity << std::endl;
        
        if(party == BOB) {
            block t;
            prg.random_block(&t, 1);
            delta = mod(_mm_extract_epi64(t, 0));
            std::cout << "delta: " << delta << std::endl;
            lambda = mod(_mm_extract_epi64(t, 1));
            auth = std::make_shared<AuthDual<IO>>(party, num_batch, root_of_unity);
            uint64_t io_start = netIOUsage(ios, threads);
            vole = std::make_shared<VoleTriple<IO>>(3-party, threads, ios);
            vole->setup(delta);
            std::cout << "vole setup network usage: " << (netIOUsage(ios, threads)-io_start) << std::endl;
            auth->initVrf(lambda, ios[0], threads);
            prg.random_data(&public_mac, sizeof(uint64_t));
            public_mac = mod(public_mac);
            ios[0]->send_data(&public_mac, sizeof(uint64_t));
            ios[0]->flush();
        } else {
            auth = std::make_shared<AuthDual<IO>>(party, num_batch, root_of_unity);
            uint64_t io_start = netIOUsage(ios, threads);
            vole = std::make_shared<VoleTriple<IO>>(3-party, threads, ios);
            vole->setup();
            std::cout << "vole setup network usage: " << (netIOUsage(ios, threads)-io_start) << std::endl;
            auth->initPrv(ios[0], vole->pool, threads);
            ios[0]->recv_data(&public_mac, sizeof(uint64_t));
        }
        uint64_t io_start = netIOUsage(ios, threads);
        vole_buf = std::make_shared<VoleBuffer<IO>>(party, num_batch,
                vole->byte_memory_need_inplace(vole->ot_limit),
                vole->ot_limit, vole);
        std::cout << "vole extend network usage: " << (netIOUsage(ios, threads)-io_start) << std::endl;
        input_info = std::make_shared<InputGateInfo>(party, num_batch, num_he_ctx_slot);
        intermediate_info = std::make_shared<IntermediateInfo>(party, num_batch, num_he_ctx_slot);

        batch_gate_vec_num = 0;
        batch_input_wire_vec_num = 0;

        if(party == BOB) {
            prg.random_block(fiat_shamir_seed, 1);
            vole_buf->recv_vole(input_info, delta, vole, ios[0]);
            ios[0]->send_data(fiat_shamir_seed, sizeof(block));
            ios[0]->flush();
            vole_buf->recv_vole(intermediate_info, delta, vole, ios[0]);
            vole_buf->recv_vole(mult_info, vole, ios[0]);
#ifdef ZK_BENCHMARK
            auto start = clock_start();
#endif
            auth->pecComOpenVrf(ios[0], lambda, vole_buf->vrf_commitments, vole->pool, threads);
#ifdef ZK_BENCHMARK
            std::cout << " |- prove HE encryption and receive P's evaluated HE ciphertexts: " << time_from(start) << std::endl;
#endif
        }
    }

    ~ZKBatchCircuitExec() {

    }

    void input_gate_prv(std::vector<uint64_t> &label,
            const uint64_t *input) {
        label.resize(num_batch+1);
        memcpy(label.data(), input, num_batch*sizeof(uint64_t));

        uint64_t pec;
        bool flag_flush = vole_buf->send_vole(input_info, pec, input, vole, ios[0]);
        label[num_batch] = pec;
        if(flag_flush) {
          batch_input_wire_vec_num += auth->pecComInput(input_info, vole->pool, threads, batch_input_wire_vec_num);
        }
    }

    void input_gate_prv(std::vector<uint64_t> &label,
            const bool *input) {
        uint64_t *buf = new uint64_t[num_batch];
        for(int i = 0; i < num_batch; ++i)
            buf[i] = input[i] & 1ULL;
        input_gate_prv(label, buf);
        delete[] buf;
    }

    void input_gate_vrf(std::vector<uint64_t> &label,
            const uint64_t *input) {
        label.resize(1);
        // generate it-pecs from he decryption
        uint64_t ope, pec;
        auth->nextPec(ope);
        ope = mult_mod(ope, delta);
        input_info->getNextPecUpdate(pec, ope);
        label[0] = pec;
    }

    void input_gate_vrf(std::vector<uint64_t> &label,
            const bool *input) {
        uint64_t *dummy = nullptr;
        input_gate_vrf(label, dummy);
    }

    void input_gate_prv(std::vector<std::vector<uint64_t>> &label,
            const uint64_t *input, int num_vec) {
        for(int i = 0; i < num_vec; ++i)
            input_gate_prv(label[i], input+i*num_batch);
    }

    void input_gate_vrf(std::vector<std::vector<uint64_t>> &label,
            const uint64_t *input, int num_vec) {
        for(int i = 0; i < num_vec; ++i)
            input_gate_vrf(label[i], input+i*num_batch);
    }

    void intermediate_value_prv(std::vector<uint64_t> &label,
            const uint64_t *input) {
        label.resize(num_batch+1);
        memcpy(label.data(), input, num_batch*sizeof(uint64_t));

        uint64_t pec;
        bool flag_flush = vole_buf->send_vole(intermediate_info, pec, input, vole, ios[0]);
        label[num_batch] = pec;
        if(flag_flush) {
          batch_input_wire_vec_num += auth->pecComIntermediate(intermediate_info, vole->pool, threads, batch_input_wire_vec_num);
        }
    }

    void intermediate_value_vrf(std::vector<uint64_t> &label,
            const uint64_t *input) {
        label.resize(1);
        uint64_t ope, pec;
        auth->nextPec(ope);  // TODO check
        ope = mult_mod(ope, delta);
        intermediate_info->getNextPecUpdate(pec, ope);
        label[0] = pec;
    }

    void public_value_prv(std::vector<uint64_t> &label,
            const uint64_t *input) {
        label.resize(num_batch+1);
        memcpy(label.data(), input, num_batch*sizeof(uint64_t));
        label[num_batch] = public_mac;       
    }

    void public_value_prv(std::vector<uint64_t> &label,
            const bool *input) {
        uint64_t *buf = new uint64_t[num_batch];
        for(int i = 0; i < num_batch; ++i)
            buf[i] = input[i] & 1ULL;
        public_value_prv(label, buf);
        delete[] buf;
    }

    void public_value_vrf(std::vector<uint64_t> &label,
            const uint64_t *input) {
        label.resize(1);
        uint64_t k = 0ULL;
        for(int i = 0; i < num_batch; ++i)
            k = add_mod(k, mult_mod(input[i], auth->lag_basis[0][i]));
        k = mult_mod(k, delta);
        k = add_mod(public_mac, PR - k);
        label[0] = k;       
    }

    void public_value_vrf(std::vector<uint64_t> &label,
            const bool *input) {
        uint64_t *buf = new uint64_t[num_batch];
        for(int i = 0; i < num_batch; ++i)
            buf[i] = input[i] & 1ULL;
        public_value_vrf(label, buf);
        delete[] buf;
    }

    void output_gate_prv(uint64_t *output,
            const std::vector<uint64_t> &label) {
        ios[0]->send_data(label.data(), (num_batch+1)*sizeof(uint64_t));
        memcpy(output, label.data(), num_batch*sizeof(uint64_t));
    }

    void output_gate_prv(bool *output,
            const std::vector<uint64_t> &label) {
        for(int i = 0; i < num_batch; ++i)
            output[i] = (label[i]==0ULL)?0:1;
        ios[0]->send_data(output, num_batch*sizeof(bool));
        ios[0]->send_data(label.data()+num_batch, sizeof(uint64_t));
    }

    void output_gate_vrf(uint64_t *output,
            const std::vector<uint64_t> &label) {
        uint64_t *macs = new uint64_t[num_batch+1];
        ios[0]->recv_data(macs, (num_batch+1)*sizeof(uint64_t));
        uint64_t t = 0ULL;
        for(int i = 0; i < num_batch; ++i)
            t = add_mod(t, mult_mod(macs[i], auth->lag_basis[0][i]));
        t = mult_mod(t, delta);
        t = add_mod(t, label[0]);
        if(t != macs[num_batch]) {
            throw std::invalid_argument("output PAC error.");
        }
        memcpy(output, macs, num_batch);
        delete[] macs;
    }

    void output_gate_vrf(bool *output,
            const std::vector<uint64_t> &label) {
        uint64_t mac;
        ios[0]->recv_data(output, num_batch*sizeof(bool));
        ios[0]->recv_data(&mac, sizeof(uint64_t));
        uint64_t t = 0ULL;
        uint64_t choice[2];
        choice[0] = 0ULL;
        for(int i = 0; i < num_batch; ++i) {
            choice[1] = auth->lag_basis[0][i];
            t = add_mod(t, choice[output[i]]);
        }
        t = mult_mod(t, delta);
        t = add_mod(t, label[0]);
        if(t != mac) {
            throw std::invalid_argument("output PAC error.");
        }
    }

    void output_gate_expect_prv(const uint64_t *expect_value,
            std::vector<uint64_t> &label) {
        uint64_t mac_out = label[num_batch];
        ios[0]->send_data(&mac_out, sizeof(uint64_t));
    }

    void output_gate_expect_prv(const bool *expect_value,
            std::vector<uint64_t> &label) {
        uint64_t mac_out = label[num_batch];
        ios[0]->send_data(&mac_out, sizeof(uint64_t));
    }

    void output_gate_expect_vrf(const uint64_t *expect_value,
            std::vector<uint64_t> &label) {
        uint64_t mac_recv = 0ULL;
        ios[0]->recv_data(&mac_recv, sizeof(uint64_t));
        uint64_t t = 0ULL;
        for(int i = 0; i < num_batch; ++i)
            t = add_mod(t, mult_mod(expect_value[i], auth->lag_basis[0][i]));
        t = mult_mod(t, delta);
        t = add_mod(t, label[0]);
        if(t != mac_recv) {
            throw std::invalid_argument("output PAC error.");
        }
    }

    void output_gate_expect_vrf(const bool *expect_value,
            std::vector<uint64_t> &label) {
        uint64_t mac_recv = 0ULL;
        ios[0]->recv_data(&mac_recv, sizeof(uint64_t));
        uint64_t t = 0ULL;
        uint64_t choice[2];
        choice[0] = 0ULL;
        for(int i = 0; i < num_batch; ++i) {
            choice[1] = auth->lag_basis[0][i];
            t = add_mod(t, choice[expect_value[i]]);
        }
        t = mult_mod(t, delta);
        t = add_mod(t, label[0]);
        if(t != mac_recv) {
            throw std::invalid_argument("output PAC error.");
        }
    }

    void output_gate_expect_zero_prv(std::vector<uint64_t> &label) {
        uint64_t mac_out = label[num_batch];
        ios[0]->send_data(&mac_out, sizeof(uint64_t));
    }

    void output_gate_expect_zero_vrf(std::vector<uint64_t> &label) {
        uint64_t mac_recv = 0ULL;
        ios[0]->recv_data(&mac_recv, sizeof(uint64_t));
        if(label[0] != mac_recv) {
            throw std::invalid_argument("output PAC error.");
        }
    }

    void add_gate_prv(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const std::vector<uint64_t> &b) {
        res.resize(num_batch+1);
        for(int i = 0; i < num_batch+1; ++i)
            res[i] = add_mod(a[i], b[i]);
    }

    void add_const_gate_prv(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const uint64_t &b) {
        res.resize(num_batch+1);
        for(int i = 0; i < num_batch; ++i)
            res[i] = add_mod(a[i], b);
    }

    void add_gate_vrf(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const std::vector<uint64_t> &b) {
        res.resize(1);
        res[0] = add_mod(a[0], b[0]);
    }

    void add_const_gate_vrf(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const uint64_t &b) {
        res.resize(1);
        uint64_t k = mult_mod(auth->lag_basis_low_sum, b);
        res[0] = add_mod(a[0], PR - k); // incorrect? missing Delta?
    }

    void sub_gate_prv(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const std::vector<uint64_t> &b) {
        res.resize(num_batch+1);
        for(int i = 0; i < num_batch+1; ++i)
            res[i] = add_mod(a[i], PR - b[i]);
    }

    void sub_const_gate_prv(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const uint64_t &b) {
        res.resize(num_batch+1);
        for(int i = 0; i < num_batch; ++i)
            res[i] = add_mod(a[i], PR - b);
    }

    void sub_gate_vrf(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const std::vector<uint64_t> &b) {
        res.resize(1);
        res[0] = add_mod(a[0], PR - b[0]);
    }

    void sub_const_gate_vrf(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const uint64_t &b) {
        res.resize(1);
        uint64_t k = mult_mod(auth->lag_basis_low_sum, b);
        res[0] = add_mod(a[0], PR - k); // incorrect? missing Delta?
    }

    void mul_gate_prv(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const std::vector<uint64_t> &b) {
        res.resize(num_batch+1);
        uint64_t *product = new uint64_t[num_batch];
        polynomial_multiply_degree_reduction_point(product,
                a.data(), b.data(), num_batch);
        uint64_t pec_high, pec_high_rand_val;
        uint64_t pec_low, pec_low_rand_val;
        vole_buf->send_vole(pec_low, pec_low_rand_val,
                pec_high, pec_high_rand_val, vole, ios[0]);
        memcpy(res.data(), product, num_batch*sizeof(uint64_t));
        res[num_batch] = pec_low;
        bool flag_flush = mult_info->insert(a.data(), b.data(), product,
                a[num_batch], b[num_batch],
                pec_low, pec_high, pec_low_rand_val, pec_high_rand_val);
        if(flag_flush) {
            // ask verifier to send seed
            vole_buf->send_vole_compress_signal(ios[0]);
#ifdef ZK_BENCHMARK
            std::cout << " |- compress" << std::endl;
            auto start = clock_start();
#endif
            // finish polynomial multiplication 
            mult_info->outWirePolyGen(vole->pool, threads, log_num_batch);
            // compress
#ifdef ZK_BENCHMARK
            std::cout << "  |- polynomial multiplication: " << time_from(start) << std::endl;
            start = clock_start();
#endif
            char *commitments = new char[2*emp::Hash::DIGEST_SIZE];
            batch_gate_vec_num += auth->pecComMult(commitments, mult_info, vole->pool, threads, batch_gate_vec_num);
            //std::cout << "batch gate vector num: " << batch_gate_vec_num << std::endl;
            ios[0]->send_data(commitments, 2*emp::Hash::DIGEST_SIZE*sizeof(char));
            ios[0]->flush();
            delete[] commitments;
#ifdef ZK_BENCHMARK
            std::cout << "  |- commit to HE ciphertext: " << time_from(start) << std::endl;
            start = clock_start();
#endif
            block sd[2];
            ios[0]->recv_data(sd, 2*sizeof(block));
            mult_info->compressSend(sd[0], sd[1], vole->pool, threads);
#ifdef ZK_BENCHMARK
            std::cout << "  |- compress authenticated materials: " << time_from(start) << std::endl;
#endif
        }
        delete[] product;
    }

    void mul_gate_vrf(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const std::vector<uint64_t> &b) {
        res.resize(1);
        uint64_t ope, ope_high, pec, pec_high;
        auth->nextPec(ope, ope_high);
        ope = mult_mod(ope, delta);
        ope_high = mult_mod(ope_high, delta);
        mult_info->getNextPecUpdate(pec, pec_high,
                ope, ope_high);
        res[0] = pec;

        bool flag_flush = mult_info->insert(a[0], b[0], pec, pec_high);
        if(flag_flush) {
            block sd[2];
            vole_buf->getVrfSeed(sd[0], sd[1]);
            mult_info->compressRecv(sd[0], sd[1], delta, vole->pool, threads);
        }
    }

    void mul_const_gate_prv(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const uint64_t &b) {
        res.resize(num_batch+1);
        for(int i = 0; i < num_batch+1; ++i)
            res[i] = mult_mod(a[i], b);
    }

    void mul_const_gate_vrf(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const uint64_t &b) {
        res.resize(1);
        res[0] = mult_mod(a[0], b);
    }

    void negate_gate_prv(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a) {
        res.resize(num_batch+1);
        for(int i = 0; i < num_batch+1; ++i)
            res[i] = PR - a[i];
    }

    void negate_gate_vrf(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a) {
        res.resize(1);
        res[0] = PR - a[0];
    }

    void inner_product_plain_prv(uint64_t &mac_res,
            std::vector<uint64_t> &poly_res,
            std::vector<uint64_t> &mac,
            std::vector<uint64_t> &lhs,
            uint64_t *rhs) {
        mult_info->InnerProductPlainPrv(mac_res, poly_res,
                mac, lhs, rhs, auth->lag_basis[0], log_num_batch,
                vole->pool, threads);
    }

    void inner_product_plain_vrf(uint64_t &mac_res,
            std::vector<uint64_t> &mac,
            uint64_t *rhs) {
        mult_info->InnerProductPlainVrf(mac_res,
                mac, rhs, auth->lag_basis[0],
                vole->pool, threads);
    }

    void finish_input_wire_commitment() {
        if(party == ALICE) {
            vole_buf->send_vole_final(ios[0]);
            batch_input_wire_vec_num += auth->pecComInput(input_info, vole->pool, threads, batch_input_wire_vec_num);
#ifdef ZK_BENCHMARK
            auto start = clock_start();
#endif
            ios[0]->recv_data(fiat_shamir_seed, sizeof(block));
            input_info->compress(fiat_shamir_seed[0], vole->pool, threads);
#ifdef ZK_BENCHMARK
            std::cout << " |- check input consistency: " << time_from(start) << std::endl;
            std::cout << "--------- finish input wires" << std::endl;
#endif
        } else {
          // pointer in auth should point to the next array
          if(auth->pt_ope_val[1] != 0) {
            auth->pt_ope_array[1]++;
            auth->pt_ope_val[1] = 0;
          }
        }
    }

    void finish_intermediate_wire_commitment() {
        if(party == ALICE) {
            vole_buf->send_vole_intermediate_final(ios[0]);
            batch_input_wire_vec_num = auth->pecComIntermediate(intermediate_info, vole->pool, threads, batch_input_wire_vec_num);
        }
    }

    void finish_mult_gate_commitment() {
#ifdef ZK_BENCHMARK
        std::cout << "--------- finish mult gates" << std::endl;
#endif
        if(party == ALICE) {
            vole_buf->send_vole_mult_final(ios[0]);
#ifdef ZK_BENCHMARK
            auto start = clock_start();
#endif
            mult_info->outWirePolyGen(vole->pool, threads, log_num_batch);
#ifdef ZK_BENCHMARK
            std::cout << " |- finish polynomials multiplication: " << time_from(start) << std::endl;

            start = clock_start();
#endif
            char *commitments = new char[2*emp::Hash::DIGEST_SIZE];
            memset(commitments, 0, 2*emp::Hash::DIGEST_SIZE*sizeof(char));
            int he_mult_ctx_n = auth->pecComMult(commitments, mult_info, vole->pool, threads, batch_gate_vec_num);
            if(he_mult_ctx_n > 0) {
                bool empty_flag = false;
                ios[0]->send_data(&empty_flag, sizeof(bool));
                ios[0]->send_data(commitments, 2*emp::Hash::DIGEST_SIZE*sizeof(char));
                batch_gate_vec_num += he_mult_ctx_n;
            } else {
                bool empty_flag = true;
                ios[0]->send_data(&empty_flag, sizeof(bool));
            }
            ios[0]->flush();
            delete[] commitments;
#ifdef ZK_BENCHMARK
            std::cout << " |- PAC generation (HE ciphertext evaluation): " << time_from(start) << std::endl;
            start = clock_start();
#endif
            auth->pecComOpenPrv(ios[0], lambda, vole->pool, threads);
#ifdef ZK_BENCHMARK
            std::cout << " |- check V's HE encryption and open evaluated HE ciphertexts: " << time_from(start) << std::endl;
            start = clock_start();
#endif
            input_info->compressFinal(auth->lag_basis[0], ios[0]);
            ios[0]->recv_data(fiat_shamir_seed+1, 2*sizeof(block));
#ifdef ZK_BENCHMARK
            std::cout << " |- input consistency: " << time_from(start) << std::endl;
            start = clock_start();
#endif
            mult_info->compressSend(fiat_shamir_seed[1], fiat_shamir_seed[2], vole->pool, threads);
            mult_info->compressSendFinal(auth->lag_basis[0], ios[0], threads);
#ifdef ZK_BENCHMARK
            std::cout << " |- check polynomial and multiplication consistency: " << time_from(start) << std::endl;
#endif
        } else {
#ifdef ZK_BENCHMARK
            auto start = clock_start();
#endif
            input_info->compress(fiat_shamir_seed[0], vole->pool, threads);
            input_info->compressFinal(auth->lag_basis[0], ios[0]);
#ifdef ZK_BENCHMARK
            std::cout << " |- check input consistency: " << time_from(start) << std::endl;
#endif
            prg.random_block(fiat_shamir_seed+1, 2);
            ios[0]->send_data(fiat_shamir_seed+1, 2*sizeof(block));
            ios[0]->flush();
#ifdef ZK_BENCHMARK
            start = clock_start();
#endif
            mult_info->compressRecv(fiat_shamir_seed[1], fiat_shamir_seed[2], delta, vole->pool, threads);
            mult_info->compressRecvFinal(auth->lag_basis[0], auth->lag_basis[1], delta, ios[0], threads);
#ifdef ZK_BENCHMARK
            std::cout << " |- check polynomial and multiplication consistency: " << time_from(start) << std::endl;
#endif
        }

#ifdef ZK_BENCHMARK
        std::cout << "--------- finish consistency check" << std::endl;
#endif
    }

    ThreadPool* getThreadPool() {
      return vole->pool;
    }

private:
    int party, num_batch, threads;
    int log_num_batch;
    uint64_t delta, lambda;
    uint64_t public_mac;
    block fiat_shamir_seed[3];
    emp::PRG prg;

    IO **ios;
    std::shared_ptr<AuthDual<IO>> auth;
    std::shared_ptr<VoleBuffer<IO>> vole_buf;
    std::shared_ptr<InputGateInfo> input_info;
    std::shared_ptr<IntermediateInfo> intermediate_info;
    std::shared_ptr<MultGateInfo> mult_info;
    std::shared_ptr<VoleTriple<IO>> vole;

    int batch_input_wire_vec_num;
    int batch_gate_vec_num;
};
