#pragma once

#include "vole/vole.h"
#include "batch-zk/input_gate_info.h"
#include "batch-zk/mult_gate_info.h"

template<typename IO>
class VoleBuffer {
public:

    int num_val;

    __uint128_t *send_vole_buffer = nullptr;    // prover's vole
    uint64_t *recv_vole_buffer = nullptr;       // verifier's vole

    uint64_t *diff_buffer = nullptr;

    uint64_t vole_inplace_buffer_sz;
    uint64_t num_vole_inplace;

    uint64_t pt_value, pt_diff;
    uint64_t pt_value_finish_input;
    uint64_t pt_value_finish_intermediate;

    bool first_run;

    int vole_renew_threshold;
    int diff_buffer_sz;
    int num_wire_in_buf;

    std::vector<emp::block> vrf_seed;
    int vrf_seed_pt;
    std::vector<char*> vrf_commitments;

    VoleBuffer(int party, int num_val,
            uint64_t buffer_sz, uint64_t num_useful,
            std::shared_ptr<VoleTriple<IO>> vole) : num_val(num_val) {
        vole_inplace_buffer_sz = buffer_sz;
        num_vole_inplace = num_useful;

        num_wire_in_buf = (num_useful/(num_val+1));
        vole_renew_threshold = (num_val+1) * num_wire_in_buf;
        diff_buffer_sz = num_val * num_wire_in_buf;

        pt_value = vole_renew_threshold;
        pt_diff = 0;
        pt_value = 0;

        vrf_seed_pt = 0;

        if(party == ALICE) {
            send_vole_buffer = new __uint128_t[vole_inplace_buffer_sz];
            vole->extend_inplace(send_vole_buffer, vole_inplace_buffer_sz);
        } else {
            recv_vole_buffer = new uint64_t[vole_inplace_buffer_sz];
            vole->extend_inplace(recv_vole_buffer, vole_inplace_buffer_sz);
        }
        diff_buffer = new uint64_t[diff_buffer_sz];
        first_run = true;
    }

    ~VoleBuffer() {
        if(send_vole_buffer != nullptr) delete[] send_vole_buffer;
        if(recv_vole_buffer != nullptr) delete[] recv_vole_buffer;
        if(diff_buffer != nullptr) delete[] diff_buffer;
        for(int i = 0; i < vrf_commitments.size(); ++i)
            delete[] vrf_commitments[i];
    }

    /* -------------------- input wires -------------------- */

    /**
     * @brief for input wires, prover generates IT-MAC and IT-PAC
     *        and store materials in input_info
     * 
     * @param input_info 
     * @param pec 
     * @param val_input 
     * @param vole 
     * @param io 
     */
    bool send_vole(std::shared_ptr<InputGateInfo> input_info,
            uint64_t &pec,
            const uint64_t *val_input, std::shared_ptr<VoleTriple<IO>> vole, IO *io) {
        // if running out of VOLE correlations
        //   1) send VOLE renew flag = true
        //   2) extend VOLE
        if(pt_value+num_val+1 > vole_renew_threshold) {
            bool flag = true;
            io->send_data(&flag, sizeof(bool));
            io->flush(); // TODO need?
            io->send_data(diff_buffer, diff_buffer_sz*sizeof(uint64_t));
            vole->extend_inplace(send_vole_buffer, vole_inplace_buffer_sz);
            pt_value = 0;
            pt_diff = 0;
        }
        // generate IT-MACs
        // parse random VOLE and store offset r - x
        uint64_t *mac = new uint64_t[num_val];
        for(int i = 0; i < num_val; ++i) {
            block ret = (block)send_vole_buffer[pt_value];
            mac[i] = _mm_extract_epi64(ret, 0);
            uint64_t val_rand = _mm_extract_epi64(ret, 1);
            diff_buffer[pt_diff] = add_mod(val_rand, PR - val_input[i]);
            pt_value++;
            pt_diff++;
        }
        // generate IT-PAC
        // store random VOLE, defer computing offset
        block ret = (block)send_vole_buffer[pt_value];
        pec = _mm_extract_epi64(ret, 0);
        uint64_t pec_rand_val = _mm_extract_epi64(ret, 1);
        pt_value++;
        // store information in input_info
        bool flag_flush = input_info->insert(mac, pec, val_input, pec_rand_val);
        delete[] mac;
        return flag_flush;
    }

    /**
     * @brief wrap up the commitment to input wire values
     * 
     * @param io 
     */
    void send_vole_final(IO *io) {
        bool flag = false;
        io->send_data(&flag, sizeof(bool));
        io->flush();
        io->send_data(&pt_diff, sizeof(int));
        io->send_data(diff_buffer, pt_diff*sizeof(uint64_t));
        io->send_data(&pt_value, sizeof(uint64_t));
        io->flush();
    }

    /**
     * @brief for input wires, verifier generates IT-MAC and IT-PAC
     *        and store materials in input_info
     * @todo logic errors, maybe put down the VOLE generation in constructor
     * 
     * @param input_info 
     * @param delta 
     * @param vole 
     * @param io 
     */
    void recv_vole(std::shared_ptr<InputGateInfo> input_info,
            uint64_t delta, std::shared_ptr<VoleTriple<IO>> vole, IO *io) {
        uint64_t *mac_key = new uint64_t[num_val];
        uint64_t pec_key;
        bool flag;
        bool flag_flush;

    // temporary solution: verifier sample seed here using a fixed secret key
    // when it needs the seed, use the same key to generate
    /*PRG prg(&zero_block);
    block seed;
    prg.random_block(&seed, 1);
    io->send_data(&seed, sizeof(block));
    io->flush();
    std::cout << "send seed: " << seed << std::endl;*/

        io->recv_data(&flag, sizeof(bool));
        while(flag == true) {
            if(flag == true) {
                io->recv_data(diff_buffer, diff_buffer_sz*sizeof(uint64_t));
                int k = 0;
                for(int i = 0; i < num_wire_in_buf; ++i) {
                    for(int j = 0; j < num_val; ++j) {
                        uint64_t t = mult_mod(diff_buffer[pt_diff++], delta);
                        mac_key[j] = add_mod(recv_vole_buffer[k++], t);
                    }
                    pec_key = recv_vole_buffer[k++];
                    input_info->insert(mac_key, pec_key);
                }
                pt_diff = 0;
            } else break;
            vole->extend_inplace(recv_vole_buffer, vole_inplace_buffer_sz);
            io->recv_data(&flag, sizeof(bool));
        }
        int num_diff;
        io->recv_data(&num_diff, sizeof(int));
        io->recv_data(diff_buffer, num_diff*sizeof(uint64_t));
        io->recv_data(&pt_value_finish_input, sizeof(uint64_t));
        int k = 0;
        for(int i = 0; i < num_diff/num_val; ++i) {
            for(int j = 0; j < num_val; ++j) {
                uint64_t t = mult_mod(diff_buffer[pt_diff++], delta);
                mac_key[j] = add_mod(recv_vole_buffer[k++], t);
            }
            pec_key = recv_vole_buffer[k++];
            input_info->insert(mac_key, pec_key);
        }
        delete[] mac_key;
    }


    /* -------------------- intermediate wires -------------------- */

    /**
     * @brief for intermediate wires (that does not need extraction),
     *        prover generates IT-PAC
     *        and store materials in intermediate_info
     * 
     * @param intermediate_info 
     * @param pec 
     * @param vole 
     * @param io 
     */
    bool send_vole(std::shared_ptr<IntermediateInfo> intermediate_info,
            uint64_t &pec, const uint64_t *val_input, 
            std::shared_ptr<VoleTriple<IO>> vole, IO *io) {
        // if running out of VOLE correlations
        //   1) send VOLE renew flag = true
        //   2) extend VOLE
        if(pt_value+1 > vole_renew_threshold) {
            bool flag = true;
            io->send_data(&flag, sizeof(bool));
            io->flush(); // TODO need?
            vole->extend_inplace(send_vole_buffer, vole_inplace_buffer_sz);
            pt_value = 0;
        }
        // generate IT-PAC
        // store random VOLE, defer computing offset
        block ret = (block)send_vole_buffer[pt_value];
        pec = _mm_extract_epi64(ret, 0);
        uint64_t pec_rand_val = _mm_extract_epi64(ret, 1);
        pt_value++;
        // store information in input_info
        bool flag_flush = intermediate_info->insert(pec, val_input, pec_rand_val);
        return flag_flush;
    }

    /**
     * @brief wrap up the commitment to input wire values
     * 
     * @param io 
     */
    void send_vole_intermediate_final(IO *io) {
        bool flag = false;
        io->send_data(&flag, sizeof(bool));
        io->flush();
        io->send_data(&pt_value, sizeof(uint64_t));
        io->flush();
    }

    /**
     * @brief for input wires, verifier generates IT-MAC and IT-PAC
     *        and store materials in input_info
     * @todo logic errors, maybe put down the VOLE generation in constructor
     * 
     * @param intermediate_info 
     * @param delta 
     * @param vole 
     * @param io 
     */
    void recv_vole(std::shared_ptr<IntermediateInfo> intermediate_info,
            uint64_t delta, std::shared_ptr<VoleTriple<IO>> vole, IO *io) {
        uint64_t pec_key;
        bool flag;
        bool freshed = false;

        io->recv_data(&flag, sizeof(bool));
        while(flag == true) {
            int k = freshed?0:pt_value_finish_input;
            for(int i = k; i < vole_inplace_buffer_sz; ++i) {
              intermediate_info->insert(recv_vole_buffer[i]);
            }
            vole->extend_inplace(recv_vole_buffer, vole_inplace_buffer_sz);
            freshed = true;
            io->recv_data(&flag, sizeof(bool));
        }
        int k = freshed?0:pt_value_finish_input;
        io->recv_data(&pt_value_finish_intermediate, sizeof(uint64_t));
        for(int i = k; i < pt_value_finish_intermediate; ++i) {
            intermediate_info->insert(recv_vole_buffer[i]);
        }
    }




    /* -------------------- mult gates -------------------- */

    /**
     * @brief for mult gates, prover stores random VOLE for IT-PACs
     * 
     * @param pec_low 
     * @param pec_low_rand_val 
     * @param pec_high 
     * @param pec_high_rand_val 
     * @param vole 
     * @param io 
     */
    void send_vole(uint64_t &pec_low, uint64_t &pec_low_rand_val,
            uint64_t &pec_high, uint64_t &pec_high_rand_val, 
            std::shared_ptr<VoleTriple<IO>> vole, IO *io) {
        if(pt_value+1 >= num_vole_inplace) {
            uint8_t flag = 1;
            io->send_data(&flag, sizeof(uint8_t));
            io->flush(); // TODO need?
            vole->extend_inplace(send_vole_buffer, vole_inplace_buffer_sz);
            pt_value = 0;
        }
        block ret = (block)send_vole_buffer[pt_value];
        pec_low = _mm_extract_epi64(ret, 0);
        pec_low_rand_val = _mm_extract_epi64(ret, 1);
        pt_value++;
        ret = (block)send_vole_buffer[pt_value];
        pec_high = _mm_extract_epi64(ret, 0);
        pec_high_rand_val = _mm_extract_epi64(ret, 1);
        pt_value++;
    }

    void send_vole_compress_signal(IO *io) {
        uint8_t flag = 2;
        io->send_data(&flag, sizeof(uint8_t));
        io->flush();
    }

    void send_vole_mult_final(IO *io) {
        uint8_t flag = 0;
        io->send_data(&flag, sizeof(uint8_t));
        io->send_data(&pt_value, sizeof(uint64_t));
        io->flush();
    }

    /**
     * @brief for mult gates, verifier stores random VOLE for IT-PACs
     * 
     * @param mult_info 
     * @param vole 
     * @param io 
     */
    void recv_vole(std::shared_ptr<MultGateInfo> mult_info,
            std::shared_ptr<VoleTriple<IO>> vole, IO *io) {
        PRG prg;
        uint8_t flag = 1;
        bool freshed = false;
        while(flag != 0) {
            io->recv_data(&flag, sizeof(uint8_t));
            if(flag == 2) {
                int sz = vrf_commitments.size();
                vrf_commitments.resize(sz+1);
                vrf_commitments[sz] = new char[2*emp::Hash::DIGEST_SIZE];
                io->recv_data(vrf_commitments[sz], 2*emp::Hash::DIGEST_SIZE*sizeof(char));
                block sd[2];
                prg.random_block(sd, 2);
                sz = vrf_seed.size();
                vrf_seed.resize(sz+2);
                vrf_seed[sz] = sd[0];
                vrf_seed[sz+1] = sd[1];
                io->send_data(sd, 2*sizeof(block));
                io->flush();
            } else if(flag == 1) {
                if(freshed) {
                    mult_info->insert(recv_vole_buffer, num_vole_inplace);
                } else {
                    mult_info->insert(recv_vole_buffer+pt_value_finish_intermediate,
                        num_vole_inplace-pt_value_finish_intermediate);
                    freshed = true;
                }
                vole->extend_inplace(recv_vole_buffer, vole_inplace_buffer_sz);
            }
        }
        uint64_t num;
        io->recv_data(&num, sizeof(uint64_t));
        if(freshed) {
            mult_info->insert(recv_vole_buffer, num);
        } else {
            mult_info->insert(recv_vole_buffer+pt_value_finish_intermediate,
                num-pt_value_finish_intermediate);
        }

        bool empty_flag = false;
        io->recv_data(&empty_flag, sizeof(bool));
        if(empty_flag == true) {
            return;
        }
        int sz = vrf_commitments.size();
        vrf_commitments.resize(sz+1);
        vrf_commitments[sz] = new char[2*emp::Hash::DIGEST_SIZE];
        io->recv_data(vrf_commitments[sz], 2*emp::Hash::DIGEST_SIZE*sizeof(char));
    }

    void getVrfSeed(block &seed0, block &seed1) {
        seed0 = vrf_seed[vrf_seed_pt];
        seed1 = vrf_seed[vrf_seed_pt+1];
        vrf_seed_pt += 2;
    }
};
