#pragma once

#include "batch-zk/utility.h"

class InputGateInfo {
public:

    int party;
    int pt_array, pt_wire, num_point;
    int pt_array_x, pt_wire_x;
    int pt_array_fetch, pt_wire_fetch;
    int max_count;

    uint64_t *val_sum_global = nullptr;
    uint64_t pec_sum_global;

    std::vector<uint64_t*> it_mac;
    std::vector<uint64_t*> it_pec;
    std::vector<uint64_t*> input_val;
    std::vector<uint64_t*> vole_rand_val;

    InputGateInfo(int party, int num_point, int num_he_ctx_slot)
        : party(party), num_point(num_point), max_count(num_he_ctx_slot) {
        pt_array = pt_wire = 0;
        pt_array_x = pt_wire_x = 0;
        resetBuf();
    }

    ~InputGateInfo() {
    }

    int getBufSz() {
        return pt_array * max_count + pt_wire;
    }

    void resetBuf() {
        cleanBuf();
        it_mac.push_back(new uint64_t[num_point*max_count]);
        it_pec.push_back(new uint64_t[max_count]);
        if(party == ALICE) {
            input_val.push_back(new uint64_t[num_point*max_count]);
            memset(input_val[0], 0, num_point*max_count*sizeof(uint64_t));
            vole_rand_val.push_back(new uint64_t[max_count]);
            memset(vole_rand_val[0], 0, max_count*sizeof(uint64_t));
        }
        pt_array = 0;
        pt_wire = 0;

        pt_array_fetch = 0;
        pt_wire_fetch = 0;
    }

    void cleanBuf() {
        for(int i = 0; i < pt_array; ++i) {
            delete[] it_mac[i];
            delete[] it_pec[i]; 
        }
        it_mac.resize(0);
        it_pec.resize(0);
    }

    void cleanTmpBuf() {
        if(party == ALICE) {
            for(int i = 0; i < pt_array_x; ++i) {
                delete[] input_val[i];
                delete[] vole_rand_val[i];
            }
        }
        input_val.resize(0);
        vole_rand_val.resize(0);
        pt_array_x = 0;
        pt_wire_x = 0;
    }

    /**
     * @brief verifier store authentication info in buffer
     *        buffers: it_mac, it_pec
     * 
     * @param it_mac_ 
     * @param it_pec_ 
     */
    void insert(const uint64_t *it_mac_, const uint64_t it_pec_) {
        memcpy(it_mac[pt_array]+pt_wire*num_point, it_mac_,
                num_point*sizeof(uint64_t));
        it_pec[pt_array][pt_wire] = it_pec_;
        pt_wire++;

        if(pt_wire == max_count) {
            it_mac.push_back(new uint64_t[num_point*max_count]);
            it_pec.push_back(new uint64_t[max_count]);
            pt_wire = 0;
            pt_array++;
        }
    }

    /**
     * @brief prover store authentication info in buffer
     *        buffers: it_mac, it_pec, input_val, vole_rand_val
     * 
     * @param it_mac_ MACs
     * @param it_pec_ PAC
     * @param input_val_ input wire values
     * @param vole_rand_val_ committed value in random VOLE
     */
    bool insert(const uint64_t *it_mac_, const uint64_t it_pec_,
            const uint64_t *input_val_, const uint64_t vole_rand_val_) {
        memcpy(it_mac[pt_array]+pt_wire*num_point, it_mac_,
                num_point*sizeof(uint64_t));
        it_pec[pt_array][pt_wire] = it_pec_;
        memcpy(input_val[pt_array_x]+pt_wire_x*num_point, input_val_,
                num_point*sizeof(uint64_t));
        vole_rand_val[pt_array_x][pt_wire_x] = vole_rand_val_;
        pt_wire++;
        pt_wire_x++;

        // if current buffers are full, allocate the next one
        if(pt_wire == max_count) {
            it_mac.push_back(new uint64_t[num_point*max_count]);
            it_pec.push_back(new uint64_t[max_count]);
            input_val.push_back(new uint64_t[num_point*max_count]);
            memset(input_val.back(), 0, num_point*max_count*sizeof(uint64_t)); // TODO may delete
            vole_rand_val.push_back(new uint64_t[max_count]);
            memset(vole_rand_val.back(), 0, max_count*sizeof(uint64_t)); // TODO may delete
            pt_wire = 0;
            pt_wire_x = 0;
            pt_array++;
            pt_array_x++;
            if(pt_array_x == array_batch_limit) {
              return true;
            }
        }
        else return false;
    }

    void getNextPecUpdate(uint64_t &pec, uint64_t diff) {
        pec = it_pec[pt_array_fetch][pt_wire_fetch];
        pec = add_mod(pec, PR - diff);
        it_pec[pt_array_fetch][pt_wire_fetch] = pec;
        pt_wire_fetch++;

        if(pt_wire_fetch == max_count) {
            pt_wire_fetch = 0;
            pt_array_fetch++;
        }
    }

    void compress(block seed, ThreadPool *pool, int threads) {
        int num = max_count*pt_array + pt_wire;
	    int ceil_num_u64 = ((num+1)>>1)<<1;
        uint64_t *coefficient = new uint64_t[ceil_num_u64];
        coefficient_gen_from_seed(coefficient, seed, ceil_num_u64);

        vector<future<void>> fut;

        val_sum_global = new uint64_t[num_point];
        memset(val_sum_global, 0, num_point*sizeof(uint64_t));
        uint64_t *val_sum = new uint64_t[threads*num_point];
        memset(val_sum, 0, threads*num_point*sizeof(uint64_t));

        int array_n_each_thread = (pt_array+threads) / threads;
        int start = 0, end = min(array_n_each_thread, pt_array+1);
        for(int l = 0; l < threads-1; ++l) {
            if(start >= pt_array+1) {start = pt_array+1; end = pt_array+1; break;}
            uint64_t *val_sum_this = val_sum + l * num_point;
            fut.push_back(pool->enqueue([this, val_sum_this, start, end, coefficient](){
                int s = start*max_count;
                for(int i = start; i < end; ++i) {
                    int k = 0;
                    for(int j = 0; j < ((i==pt_array)?pt_wire:max_count); ++j) {
                        for(int r = 0; r < num_point; ++r)
                            val_sum_this[r] = add_mod(val_sum_this[r],
                                    mult_mod(it_mac[i][k++], coefficient[s]));
                        s++;
                    }
                }
            }));
            start = end;
            end = min(start+array_n_each_thread, pt_array+1);
        }
        int s = start*max_count;
        uint64_t *val_sum_this = val_sum + (threads-1) * num_point;
        for(int i = start; i < end; ++i) {
            int k = 0;
            for(int j = 0; j < ((i==pt_array)?pt_wire:max_count); ++j) {
                for(int r = 0; r < num_point; ++r)
                    val_sum_this[r] = add_mod(val_sum_this[r],
                            mult_mod(it_mac[i][k++], coefficient[s]));
                s++;
            }
        }

        for(auto &f : fut) f.get();
        fut.resize(0);

        memcpy(val_sum_global, val_sum, num_point*sizeof(uint64_t));
        for(int j = 1; j < threads; ++j) {
            val_sum_this = val_sum + j * num_point;
            for(int r = 0; r < num_point; ++r)
                val_sum_global[r] = add_mod(val_sum_global[r], val_sum_this[r]);
        }
        delete[] val_sum;

        uint64_t *pec_sum = new uint64_t[threads];
        memset(pec_sum, 0, threads*sizeof(uint64_t));
        start = 0;
        end = min(array_n_each_thread, pt_array+1);
        for(int l = 0; l < threads-1; ++l) {
            if(start >= pt_array+1) {start = pt_array+1; end = pt_array+1; break;}
            fut.push_back(pool->enqueue([this, pec_sum, start, end, l, coefficient](){
                int s = start*max_count;
                for(int i = start; i < end; ++i) {
                    for(int j = 0; j < ((i==pt_array)?pt_wire:max_count); ++j) {
                        pec_sum[l] = add_mod(pec_sum[l], mult_mod(it_pec[i][j], coefficient[s]));
                        s++;
                    }
                }
            }));
            start = end;
            end = min(start+array_n_each_thread, pt_array+1);
        }
        s = start*max_count;
        for(int i = start; i < end; ++i) {
            for(int j = 0; j < ((i==pt_array)?pt_wire:max_count); ++j) {
                pec_sum[threads-1] = add_mod(pec_sum[threads-1], mult_mod(it_pec[i][j], coefficient[s++]));
            }
        }

        for(auto &f : fut) f.get();
        for(int l = 1; l < threads; ++l)
            pec_sum[0] = add_mod(pec_sum[0], pec_sum[l]);
        pec_sum_global = pec_sum[0];

        delete[] coefficient;
        delete[] pec_sum;
    }

    template<typename IO>
    void compressFinal(uint64_t *lag_basis, IO *io) {
        uint64_t mac_sum = mult_mod(val_sum_global[0], lag_basis[0]);
        for(int r = 1; r < num_point; ++r) {
            val_sum_global[r] = mult_mod(val_sum_global[r], lag_basis[r]);
            mac_sum = add_mod(val_sum_global[r], mac_sum);
        }

        //std::cout << mac_sum << "\t" << pec_sum << std::endl;
        //std::cout << "CheckEquality(input consistency): " << add_mod(mac_sum, PR - pec_sum) << std::endl;
        uint64_t res = add_mod(mac_sum, PR - pec_sum_global);
        if(party == ALICE) {
            io->send_data(&res, sizeof(uint64_t));
            io->flush();
        } else {
            uint64_t res_recv = 0;
            io->recv_data(&res_recv, sizeof(uint64_t));
            if(res != res_recv) std::cout << "[error] input consistency check error" << std::endl;
        }
        delete[] val_sum_global;
        cleanBuf();
    }
};

