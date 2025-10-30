#pragma once

#include <vector>
#include "vole/vole.h"

class ZKFpsExec {
public:
	uint64_t gid = 0;

	static ZKFpsExec *zk_fps_exec;

	ZKFpsExec() {}
	virtual ~ZKFpsExec() {}

	virtual void feed(std::vector<uint64_t> &label,
            const uint64_t *input) = 0;

	virtual void feed(std::vector<uint64_t> &label,
            const bool *input) = 0;

	virtual void feed(std::vector<std::vector<uint64_t>> &label,
            const uint64_t *input, int num_vec) = 0;

  virtual void feed_intermediate_value(std::vector<uint64_t> &label,
            const uint64_t *input) = 0;

	virtual void feed_public_value(std::vector<uint64_t> &label,
            const uint64_t *input) = 0;

	virtual void feed_public_value(std::vector<uint64_t> &label,
            const bool *input) = 0;

	virtual void reveal(uint64_t *output,
            const std::vector<uint64_t> &label) = 0;

	virtual void reveal(bool *output,
            const std::vector<uint64_t> &label) = 0;

	virtual void reveal_check(const uint64_t *expect_value,
            std::vector<uint64_t> &label) = 0;

	virtual void reveal_check(const bool *expect_value,
            std::vector<uint64_t> &label) = 0;

	virtual void reveal_check_zero(std::vector<uint64_t> &label) = 0;

	virtual void add_gate(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const std::vector<uint64_t> &b) = 0;

	virtual void add_const_gate(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const uint64_t &b) = 0;

	virtual void sub_gate(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const std::vector<uint64_t> &b) = 0;

	virtual void sub_const_gate(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const uint64_t &b) = 0;

	virtual void mul_gate(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const std::vector<uint64_t> &b) = 0;

	virtual void mul_const_gate(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a,
            const uint64_t &b) = 0;

	virtual void negate_gate(std::vector<uint64_t> &res,
            const std::vector<uint64_t> &a) = 0;
};
