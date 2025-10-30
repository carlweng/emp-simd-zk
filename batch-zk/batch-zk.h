#pragma once

#include "batch-zk/zk_fps_exec.h"
#include "batch-zk/prover_zk_fps_exec.h"
#include "batch-zk/verifier_zk_fps_exec.h"
#include "batch-zk/int_fps.h"
#include "batch-zk/bits.h"

template<typename IO>
inline void setup_batch_zk_arith(int party, int num_batch, int threads, IO **ios) {
    if(party == ALICE) {
        ZKFpsExec::zk_fps_exec = new ZKFpsExecPrv<IO>(num_batch, threads, ios);
    } else {
        ZKFpsExec::zk_fps_exec = new ZKFpsExecVrf<IO>(num_batch, threads, ios);
    }
}

template<typename IO>
inline void finish_input_wire_commitment(int party) {
    if(party == ALICE)
        ((ZKFpsExecPrv<IO>*)(ZKFpsExec::zk_fps_exec))->circuitExec->finish_input_wire_commitment();
    else 
        ((ZKFpsExecVrf<IO>*)(ZKFpsExec::zk_fps_exec))->circuitExec->finish_input_wire_commitment();
}

template<typename IO>
inline void finish_intermediate_wire_commitment(int party) {
    if(party == ALICE)
        ((ZKFpsExecPrv<IO>*)(ZKFpsExec::zk_fps_exec))->circuitExec->finish_intermediate_wire_commitment();
    else 
        ((ZKFpsExecVrf<IO>*)(ZKFpsExec::zk_fps_exec))->circuitExec->finish_intermediate_wire_commitment();
}

template<typename IO>
inline void finish_mult_gate_commitment(int party) {
    if(party == ALICE)
        ((ZKFpsExecPrv<IO>*)(ZKFpsExec::zk_fps_exec))->circuitExec->finish_mult_gate_commitment();
    else 
        ((ZKFpsExecVrf<IO>*)(ZKFpsExec::zk_fps_exec))->circuitExec->finish_mult_gate_commitment();
}

template<typename IO>
inline void final_batch_zk_arith(int party) {
    if(party == ALICE) {
        delete (ZKFpsExecPrv<IO>*)(ZKFpsExec::zk_fps_exec);
    }
    else {
        delete (ZKFpsExecVrf<IO>*)(ZKFpsExec::zk_fps_exec);
    }
}
