#pragma once

#include <vector>
#include "batch-zk/int_fps.h"

class BitFps {
public:
    std::vector<uint64_t> value;

	BitFps() {}

	BitFps(BitFps *obj) {
		this->value = std::vector<uint64_t>(obj->value);
	}

	BitFps(bool *input, int party = PUBLIC) {
		if(party == PUBLIC) {
			ZKFpsExec::zk_fps_exec->feed_public_value(value, input);
		} else {
			ZKFpsExec::zk_fps_exec->feed(value, input);
		}
	}

	void reveal(bool *out) {
		ZKFpsExec::zk_fps_exec->reveal(out, this->value);
	}

	bool reveal_expect(bool *expect) {
		ZKFpsExec::zk_fps_exec->reveal_check(expect, value);
		return true;
	}

	void reveal_zero() {
		ZKFpsExec::zk_fps_exec->reveal_check_zero(value);
	}

	BitFps operator^(const BitFps& rhs) const {
		BitFps res(*this);
        std::vector<uint64_t> c;
		ZKFpsExec::zk_fps_exec->mul_gate(c, this->value, rhs.value); 
		ZKFpsExec::zk_fps_exec->mul_const_gate(c, c, 2ULL); 
		ZKFpsExec::zk_fps_exec->negate_gate(c, c);
		ZKFpsExec::zk_fps_exec->add_gate(res.value, this->value, rhs.value);
		ZKFpsExec::zk_fps_exec->add_gate(res.value, res.value, c);
		return res;
	}

	BitFps operator^(const bool& rhs) const {
		BitFps res(*this);
        std::vector<uint64_t> c, d;
        uint64_t rhs_int = (uint64_t)rhs;
		ZKFpsExec::zk_fps_exec->mul_const_gate(c, this->value, rhs_int<<1);
		ZKFpsExec::zk_fps_exec->negate_gate(c, c);
		ZKFpsExec::zk_fps_exec->add_const_gate(res.value, this->value, rhs_int);
		ZKFpsExec::zk_fps_exec->add_gate(res.value, res.value, c);
		return res;
	}

	BitFps operator&(const BitFps& rhs) const {
		BitFps res(*this);
		ZKFpsExec::zk_fps_exec->mul_gate(res.value, this->value, rhs.value);
		return res;
	}

	BitFps operator&(const bool& rhs) const {
		BitFps res(*this);
		ZKFpsExec::zk_fps_exec->mul_const_gate(res.value, this->value, rhs);
		return res;
	}

	BitFps negate() {
		BitFps res(*this);
		ZKFpsExec::zk_fps_exec->negate_gate(res.value, this->value);
		return res;
	}
};
