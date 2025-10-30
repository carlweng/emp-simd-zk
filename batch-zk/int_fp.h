#pragma once

#include "vole/vole.h"
#include "batch-zk/esimdzk.h"

class IntFp {
public:
  int wire;
  uint64_t value;

  IntFp() {}

  IntFp(uint64_t input) {
    wire = ZKExtendBatch::circuitDesc->insert(input);
    value = input;
  }

  IntFp operator+(const IntFp& rhs) const {
    IntFp res(*this);
    res.value = add_mod(this->value, rhs.value);
    res.wire = ZKExtendBatch::circuitDesc->insert(
        res.value, this->wire, rhs.wire, 0);
    return res;
  }
  
  IntFp operator*(const IntFp& rhs) const {
    IntFp res(*this);
    res.value = mult_mod(this->value, rhs.value);
    res.wire = ZKExtendBatch::circuitDesc->insert(
        res.value, this->wire, rhs.wire, 1);
    return res;
  }
};
