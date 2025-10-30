#pragma once

// @param type: input(0), add(1), mult(2)
struct Wire {
  uint8_t type;
  int gate_idx;
  uint64_t val;
};

struct Gate {
  int left;
  int right;
  int out;
};


// there are some errors in stream version

class CircuitDesc {
public:
  // number of wire values in a circuit
  int num_input;
  int num_mult;
  int num_add;
  int num_witness;

  // mapping matrix
  std::vector<int> inputWire;
  std::vector<Gate> addGates;
  std::vector<Gate> multGates;

  // witness vector
  std::vector<struct Wire> witness;
  
  // succinct witness vector
  std::vector<uint64_t> succinctWitness;
  std::vector<std::vector<int>> networkRouting;

  CircuitDesc() {
    num_input = 0;
    num_mult = 0;
    num_add = 0;
    num_witness = 0;
    std::cout << "initialize circuti description" << std::endl;
  }

  ~CircuitDesc() {
    clear();
  }

  void clear() {
    num_input = 0;
    num_mult = 0;
    num_add = 0;
    num_witness = 0;
    inputWire.clear();
    addGates.clear();
    multGates.clear();
    witness.clear();
    succinctWitness.clear();
    networkRouting.clear();
  }

  // @function: insert a new wire
  // @output: index of output wire
  int insert(uint64_t wire_val) {
    int out_wire = num_witness;
    num_witness++;

    // save the input wire index
    inputWire.push_back(out_wire);

    // save the input wire value
    struct Wire input_wire = {(uint8_t)0, num_input, wire_val};
    num_input++;
    witness.push_back(input_wire);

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
    struct Gate gate = {left_wire, right_wire, out_wire}; // TODO fix order in stream

    if(type == 0) {
      // if addition gate
      // record input and output wire index
      addGates.push_back(gate);
      // add output wire to witness, and record addition gate index
      struct Wire add_out_wire = {(uint8_t)1, num_add, out_wire_val};
      witness.push_back(add_out_wire);
      num_add++;
    } else {
      // if multiplication gate
      // record input and output wire index
      multGates.push_back(gate);
      // add outptu wire to witness, and record mult gate index
      struct Wire mult_out_wire = {(uint8_t)2, num_mult, out_wire_val};
      witness.push_back(mult_out_wire);
      num_mult++;
    }

    return out_wire;
  }

  void buildR1CS() {
    int num_succ_wit = num_input + 3 * num_mult;

    succinctWitness.resize(num_succ_wit);
    for(int i = 0; i < num_input; ++i) {
      succinctWitness[i] = witness[inputWire[i]].val;
    }

    for(int i = 0; i < num_mult; ++i) {
      succinctWitness[num_input+i] = witness[multGates[i].left].val;
      succinctWitness[num_input+num_mult+i] = witness[multGates[i].right].val;
      succinctWitness[num_input+2*num_mult+i] = witness[multGates[i].out].val;
    }

    networkRouting.resize(2*num_mult);
    for(int i = 0; i < num_mult; ++i) {
      int left_wire = multGates[i].left;
      int right_wire = multGates[i].right;
      auto linear_comb_left = findLinearComb(left_wire);
      networkRouting[i] = linear_comb_left;
      auto linear_comb_right = findLinearComb(right_wire);
      networkRouting[i+num_mult] = linear_comb_right;
    }

    inputWire.clear();
    addGates.clear();
    multGates.clear();
    witness.clear();
  }

  std::vector<int> findLinearComb(int index) {

    std::vector<int> ret;
    switch(witness[index].type) {
      case 0: {
        // from input wire, assign new index of this input wire
        ret = {witness[index].gate_idx};
        break;
      }
      case 1: {
        int add_gate_idx = witness[index].gate_idx;
        int left_wire = addGates[add_gate_idx].left;
        int right_wire = addGates[add_gate_idx].right;
        ret = findLinearComb(left_wire);
        auto right = findLinearComb(right_wire);
        ret.insert(ret.end(), right.begin(), right.end());
        break;
      }
      case 2: {
        // from output wire of mult gate, assign new index of this input wire
        ret = {num_input + 2* num_mult + witness[index].gate_idx};
        break;
      }
      default: {
        throw std::invalid_argument("circuit description: wire type error");
        break;
      }
    }

    return ret;
  }

  void buildR1CSRandom(int num_input, int num_mult) {
    this->num_input = num_input;
    this->num_mult = num_mult;
    int num_succ_wit = num_input + 3 * num_mult;

    succinctWitness.resize(num_succ_wit);
    for(int i = 0; i < num_input; ++i) {
      succinctWitness[i] = i;
    }

    for(int i = 0; i < num_mult; ++i) {
      int a = num_input + i, b = num_input + num_mult + i;
      succinctWitness[num_input+i] = a;
      succinctWitness[num_input+num_mult+i] = b;
      succinctWitness[num_input+2*num_mult+i] = a * b;
    }

    networkRouting.resize(2*num_mult);
    for(int i = 0; i < num_mult; ++i) {
      networkRouting[i] = {(i*2395495)%num_succ_wit, (i*7329549)%num_succ_wit};
      networkRouting[i+num_mult] = {(i*2947495)%num_succ_wit, (i*3583459)%num_succ_wit};
    }

    inputWire.clear();
    addGates.clear();
    multGates.clear();
    witness.clear();
  }
};
