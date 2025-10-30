#pragma once

#include <vector>
#include "batch-zk/zk_fps_exec.h"
#include "batch-zk/prover_zk_fps_exec.h"
#include "batch-zk/verifier_zk_fps_exec.h"

class IntFps {
public:
    std::vector<uint64_t> value;

	IntFps() {}

	IntFps(IntFps *obj) {
		this->value = std::vector<uint64_t>(obj->value);
	}

	IntFps(uint64_t *input, int party = PUBLIC) {
		if(party == PUBLIC) {
			ZKFpsExec::zk_fps_exec->feed_public_value(value, input);
		} else if(party == CIRCUIT) {
			ZKFpsExec::zk_fps_exec->feed_intermediate_value(value, input);
    } else {
			ZKFpsExec::zk_fps_exec->feed(value, input);
		}
	}

	void reveal(uint64_t *out) {
		ZKFpsExec::zk_fps_exec->reveal(out, this->value);
	}

	bool reveal_expect(uint64_t *expect) {
		ZKFpsExec::zk_fps_exec->reveal_check(expect, value);
		return true;
	}

	void reveal_zero() {
		ZKFpsExec::zk_fps_exec->reveal_check_zero(value);
	}

	IntFps operator+(const IntFps& rhs) const {
		IntFps res(*this);
		ZKFpsExec::zk_fps_exec->add_gate(res.value, this->value, rhs.value);
		return res;
	}

	IntFps operator+(const uint64_t& rhs) const {
		IntFps res(*this);
		ZKFpsExec::zk_fps_exec->add_const_gate(res.value, this->value, rhs);
		return res;
	}

	IntFps operator-(const IntFps& rhs) const {
		IntFps res(*this);
		ZKFpsExec::zk_fps_exec->sub_gate(res.value, this->value, rhs.value);
		return res;
	}

	IntFps operator-(const uint64_t& rhs) const {
		IntFps res(*this);
		ZKFpsExec::zk_fps_exec->sub_const_gate(res.value, this->value, rhs);
		return res;
	}

	IntFps operator*(const IntFps& rhs) const {
		IntFps res(*this);
		ZKFpsExec::zk_fps_exec->mul_gate(res.value, this->value, rhs.value);
		return res;
	}

	IntFps operator*(const uint64_t& rhs) const {
		IntFps res(*this);
		ZKFpsExec::zk_fps_exec->mul_const_gate(res.value, this->value, rhs);
		return res;
	}

	IntFps negate() {
		IntFps res(*this);
		ZKFpsExec::zk_fps_exec->negate_gate(res.value, this->value);
		return res;
	}
};

template<typename IO>
inline void inner_product_fps(
    uint64_t &mac_res,
    std::vector<uint64_t> &poly_res,
    IntFps *x,
    uint64_t *rhs,
    int num_batch,
    int batch_sz,
    int party) {
    std::vector<uint64_t> mac(num_batch);
    if(party == ALICE) {
        std::vector<uint64_t> lhs(num_batch*batch_sz);
        int cnt = 0;
        for(int i = 0; i < num_batch; ++i) {
            mac[i] = x[i].value[batch_sz];
            memcpy(lhs.data()+cnt, x[i].value.data(),
                    batch_sz*sizeof(uint64_t));
            cnt += batch_sz;
        }
        ((ZKFpsExecPrv<IO>*)(ZKFpsExec::zk_fps_exec))->circuitExec->inner_product_plain_prv(mac_res, poly_res, mac, lhs, rhs);
    } else {
        for(int i = 0; i < num_batch; ++i) {
            mac[i] = x[i].value[0];
        }
        ((ZKFpsExecVrf<IO>*)(ZKFpsExec::zk_fps_exec))->circuitExec->inner_product_plain_vrf(mac_res, mac, rhs);
    }
}
