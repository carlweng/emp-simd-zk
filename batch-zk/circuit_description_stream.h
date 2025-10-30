#pragma once

static struct Gate {
  int left;
  int right;
  int out;
};

class CircuitDescStream {
public:
  // number of wire values in a circuit
  int num_mult;
  int num_add;
  int num_witness;

  // mapping matrix
  std::vector<Gate> addGates;
  std::vector<Gate> multGates;

  // witness vector
  std::vector<uint64_t> witness;
  std::vector<uint64_t> multLeft;
  std::vector<uint64_t> multRight;
  std::vector<uint64_t> multOut;

  CircuitDescStream() {
    num_mult = 0;
    num_add = 0;
    num_witness = 0;
    std::cout << "initialize circuti description" << std::endl;
  }

  ~CircuitDescStream() {
    addGates.clear();
    multGates.clear();
    witness.clear();
  }

  // @function: insert a new wire
  // @output: index of output wire
  int insert(uint64_t wire_val) {
    int out_wire = num_witness;
    num_witness++;
    witness.push_back(wire_val);

    return out_wire;
  }

  // @function: insert a new gate
  // @param type: type of gate (0: add, 1: mult)
  // @output: index of output wire
  int insert(uint64_t out_wire_val, int left_wire, int right_wire, int type) {
    if(left_wire < 0 || right_wire < 0)
      throw invalid_argument("input wires are not initialized");
    int out_wire = num_witness;
    num_witness++;
    struct Gate gate = {out_wire, left_wire, right_wire};
    witness.push_back(out_wire_val);
    if(type == 0) {
      addGates.push_back(gate);
      num_add++;
    } else {
      multGates.push_back(gate);
      multLeft.push_back(witness[left_wire]);
      multRight.push_back(witness[right_wire]);
      multOut.push_back(witness[out_wire]);
      num_mult++;
    }

    return out_wire;
  }

};
