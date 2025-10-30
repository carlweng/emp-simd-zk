#pragma once

#include "vole/utility.h"

static const uint64_t PR = 576460752034988033;
static const block DoublePR =
  makeBlock(576460752034988033, 576460752034988033);
static const uint64_t Low59bMask = (1ULL << 59) - 1;
static const block DoubleLow59bMask =
  makeBlock((1ULL<<59)-1,(1ULL<<59)-1);

class Prime59 {
public:
  uint64_t val;

  Prime59() {
    val = 0;
  }

  Prime59(uint64_t input, bool mod_it = true) {
    if(mod_it)
      val = mod(input);
    else val = input;
  }

  void operator=(const uint64_t rhs) {
    this->val = mod(rhs);
  }

  void operator=(const Prime59 rhs) {
    this->val = rhs.val;
  }

  bool operator==(const uint64_t rhs) {
    return (this->val == mod(rhs))?true:false;
  }

  bool operator==(const Prime59 rhs) {
    return (this->val == rhs.val)?true:false;
  }

  bool operator!=(const uint64_t rhs) {
    return (this->val == mod(rhs))?false:true;
  }

  bool operator!=(const Prime59 rhs) {
    return (this->val == rhs.val)?false:true;
  }

  Prime59 operator+(const Prime59 rhs) {
    Prime59 res(*this);
    res.val = add_mod(res.val, rhs.val);
    return res;
  }

  Prime59 operator*(const Prime59 rhs) {
    Prime59 res(*this);
    res.val = mult_mod(res.val, rhs.val);
    return res;
  }

  uint64_t mod(uint64_t x) {
    uint64_t i = x >> 59;
    i = (i << 28) - i + (x & Low59bMask);
    return (i >= PR) ? i - PR : i;
  }

  // c = a * b mod PR
  uint64_t mult_mod(uint64_t a, uint64_t b) {
    uint64_t c = 0;
    uint64_t e = mul64(a, b, (uint64_t*)&c);
    uint64_t i = (c<<5) + (e>>59);

    uint64_t j = i >> 31;
    j = (j << 28) - j + ((i << 28) & Low59bMask);
    j = (j >= PR) ? j-PR : j;

    i = j + (e & Low59bMask) + PR - i;
    i = (i >= PR) ? (i - PR) : i;
    return (i >= PR) ? (i - PR) : i;
  }

  // c = val + a mod PR
  uint64_t add_mod(uint64_t a, uint64_t b) {
    uint64_t res = a + b;
    return (res >= PR) ? (res - PR) : res;
  }

  // c = (a1 * b || a2 * b) mod PR
  static block mult_mod(block a, uint64_t b) {
    uint64_t H = _mm_extract_epi64(a, 1);
    uint64_t L = _mm_extract_epi64(a, 0);
    block bs[2];
    uint64_t * is = (uint64_t*)(bs);
    is[1] = mul64(H, b, (uint64_t*)(is+3));
    is[0] = mul64(L, b, (uint64_t*)(is+2));
    block t1 = _mm_add_epi64(_mm_slli_epi64(bs[1], 5), _mm_srli_epi64(bs[0], 59));

    block t2 = _mm_srli_epi64(t1, 31);
    block t3 = _mm_slli_epi64(t2, 28);
    t3 = _mm_sub_epi64(t3, t2);
    t3 = _mm_add_epi64(t3, _mm_slli_epi64(t1, 28) & DoubleLow59bMask);
    t3 = _mm_sub_epi64(t3, _mm_andnot_si128(_mm_cmpgt_epi64(DoublePR,t3), DoublePR));

    t3 = _mm_add_epi64(t3, bs[0]&DoubleLow59bMask);
    t1 = _mm_sub_epi64(DoublePR, t1);
    t3 = _mm_add_epi64(t3, t1); 
    t3 = _mm_sub_epi64(t3, _mm_andnot_si128(_mm_cmpgt_epi64(DoublePR,t3), DoublePR));
    return _mm_sub_epi64(t3, _mm_andnot_si128(_mm_cmpgt_epi64(DoublePR,t3), DoublePR));
  }

  // c = (a1 + b || a2 + b) mod PR
  static block add_mod(block a, uint64_t b) {
    block res = _mm_add_epi64(a, _mm_set_epi64((__m64)b, (__m64)b));
    return vec_partial_mod(res);
  }

  // c = (a1 + b1 || a2 + b2) mod PR
  static block add_mod(block a, block b) {
    block res = _mm_add_epi64(a, b);
    return vec_partial_mod(res);
  }

  // c = (a1 + b1 || a2 + b2) mod PR
  static block vec_mod(block i) {
      block x = _mm_srli_epi64(i, 59);
      x = _mm_sub_epi64(_mm_slli_epi64(x, 28), x);
    x = _mm_add_epi64(x, i & DoubleLow59bMask);
    return vec_partial_mod(x);
  }

  // (c1 || c2) = (a1 || a2) (partial) mod PR
  static block vec_partial_mod(block i) {
    return _mm_sub_epi64(i, _mm_andnot_si128(_mm_cmpgt_epi64(DoublePR,i), DoublePR));
  }
};

// 2^59 - 2^28 + 1
#define MERSENNE_PRIME_EXP 59
/*
template<typename T>
T mod(T k, T pv) {
    T i = k >> 59;
	i = (i << 28) - i + (k & Low59bMask);
	return (i >= pv) ? i - pv : i;
}
*/

/*
inline void extract_fp(__uint128_t& x) {
	x = mod(_mm_extract_epi64((block)x, 0));
}
*/

/* generate coefficient from seed */
template<typename T>
void uni_hash_coeff_gen(T* coeff, T seed, int sz) {
	coeff[0] = seed;
	for(int i = 1; i < sz; ++i)
		coeff[i] = T::mult_mod(coeff[i-1], seed);
}

/* inner product */
template<typename T>
T vector_inn_prdt_sum_red(const T *a, const T *b, int sz) {
	T res = (T)0;
	for(int i = 0; i < sz; ++i)
		res = T::add_mod(res, mult_mod(a[i], b[i]));
	return res;
}

template<typename S, typename T>
T vector_inn_prdt_sum_red(const S *a, const T *b, int sz) {
	T res = (T)0;
	for(int i = 0; i < sz; ++i)
		res = T::add_mod(res, mult_mod((T)a[i], b[i]));
	return res;
}
