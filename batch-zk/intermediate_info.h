#pragma once

#include "batch-zk/utility.h"

class IntermediateInfo {
public:
    
    int party;
    int pt_array, pt_wire, num_point;
    int pt_array_x, pt_wire_x;
    int pt_array_fetch, pt_wire_fetch;
    int max_count;

    uint64_t *val_sum_global = nullptr;
    uint64_t pec_sum_global;

    //std::vector<uint64_t*> it_mac;
    std::vector<uint64_t*> it_pec;
    std::vector<uint64_t*> input_val;
    std::vector<uint64_t*> vole_rand_val;

    IntermediateInfo(int party, int num_point, int num_he_ctx_slot)
        : party(party), num_point(num_point), max_count(num_he_ctx_slot) {
        pt_array = pt_wire = 0;
        pt_array_x = pt_wire_x = 0;
        resetBuf();
    }

    ~IntermediateInfo() {
    }

    int getBufSz() {
        return pt_array * max_count + pt_wire;
    }

    void resetBuf() {
        cleanBuf();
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
            delete[] it_pec[i]; 
        }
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
        resetBuf();
    }

    /**
     * @brief verifier store authentication info in buffer
     * 
     * @param it_pec_ 
     */
    void insert(const uint64_t it_pec_) {
        it_pec[pt_array][pt_wire] = it_pec_;
        pt_wire++;

        if(pt_wire == max_count) {
            it_pec.push_back(new uint64_t[max_count]);
            pt_wire = 0;
            pt_array++;
        }
    }

    /**
     * @brief prover store authentication info in buffer
     *        buffers: it_pec, vole_rand_val
     * 
     * @param it_pec_ PAC
     * @param vole_rand_val_ committed value in random VOLE
     */
    bool insert(const uint64_t it_pec_,
                const uint64_t *input_val_, const uint64_t vole_rand_val_) {
        it_pec[pt_array][pt_wire] = it_pec_;
        memcpy(input_val[pt_array_x]+pt_wire_x*num_point, input_val_,
                num_point*sizeof(uint64_t));
        vole_rand_val[pt_array_x][pt_wire_x] = vole_rand_val_;
        pt_wire++; 
        pt_wire_x++;

        // if current buffers are full, allocate the next one
        if(pt_wire == max_count) {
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
        return false;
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
};

