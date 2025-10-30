#pragma once

#include "batch-zk/zk_fps_exec.h"
#include "batch-zk/batch_circuit_exec.h"

template<typename IO>
class ZKFpsExecPrv : public ZKFpsExec {
public:
    ZKBatchCircuitExec<IO> *circuitExec = nullptr;

    ZKFpsExecPrv(int num_batch, int threads, IO **ios) : ZKFpsExec() {
        circuitExec = new ZKBatchCircuitExec<IO>(ALICE, num_batch, threads, ios);
    }

    ~ZKFpsExecPrv() {
        delete circuitExec;
    }

	void feed(std::vector<uint64_t> &label,
            const uint64_t *input) {
        circuitExec->input_gate_prv(label, input);
    }

	void feed(std::vector<uint64_t> &label,
            const bool *input) {
        circuitExec->input_gate_prv(label, input);
    }

	void feed(std::vector<std::vector<uint64_t>> &label,
            const uint64_t *input, int num_vec) {
        circuitExec->input_gate_prv(label, input, num_vec);
    }

	void feed_intermediate_value(std::vector<uint64_t> &label,
            const uint64_t *input) {
        circuitExec->intermediate_value_prv(label, input);
    }

	void feed_public_value(std::vector<uint64_t> &label,
            const uint64_t *input) {
        circuitExec->public_value_prv(label, input);
    }

	void feed_public_value(std::vector<uint64_t> &label,
            const bool *input) {
        circuitExec->public_value_prv(label, input);
    }

	void reveal(uint64_t *output,
            const std::vector<uint64_t> &label) {
        circuitExec->output_gate_prv(output, label);
    }

	void reveal(bool *output,
            const std::vector<uint64_t> &label) {
        circuitExec->output_gate_prv(output, label);
    }

	void reveal_check(const uint64_t *expect_value,
            std::vector<uint64_t> &label) {
        circuitExec->output_gate_expect_prv(expect_value, label); 
    }

	void reveal_check(const bool *expect_value,
            std::vector<uint64_t> &label) {
        circuitExec->output_gate_expect_prv(expect_value, label); 
    }

	void reveal_check_zero(std::vector<uint64_t> &label) {
        circuitExec->output_gate_expect_zero_prv(label); 
    }

	void add_gate(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const std::vector<uint64_t> &b) {
        circuitExec->add_gate_prv(res, a, b);
    }

	void add_const_gate(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const uint64_t &b) {
        circuitExec->add_const_gate_prv(res, a, b);
    }

	void sub_gate(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const std::vector<uint64_t> &b) {
        circuitExec->sub_gate_prv(res, a, b);
    }

	void sub_const_gate(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const uint64_t &b) {
        circuitExec->sub_const_gate_prv(res, a, b);
    }

	void mul_gate(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const std::vector<uint64_t> &b) {
        circuitExec->mul_gate_prv(res, a, b);
    }

	void mul_const_gate(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const uint64_t &b) {
        circuitExec->mul_const_gate_prv(res, a, b);
    }

	void negate_gate(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a) {
        circuitExec->negate_gate_prv(res, a); 
    }
};
