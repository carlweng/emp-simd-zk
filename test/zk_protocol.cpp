#include "emp-tool/emp-tool.h"
#include "vole/vole.h"
#include "batch-zk/batch-zk.h"
#include "test/test.h"
#if defined(__linux__)
	#include <sys/time.h>
	#include <sys/resource.h>
#elif defined(__APPLE__)
	#include <unistd.h>
	#include <sys/resource.h>
	#include <mach/mach.h>
#endif

int party, port;
int threads = 4;

/*void test_protocol(NetIO **ios, int B, int num_layer, int num_gate_per_layer) {
    setup_batch_zk_arith(party, B, threads, ios);
    PRG prg;
    uint32_t I = 65536, C1 = 65536, C2 = 16384;

    uint64_t *input_raw = new uint64_t[B*I];
    rand_field_element(input_raw, B*I/2);
    for(int i = B*I/2; i < B*I; ++i) input_raw[i] = (uint64_t)i*83+2935;

    uint32_t *indices_l1 = new uint32_t[2*C1];
    rand_index(indices_l1, 2*C1, I, zero_block);
    uint32_t *indices_l2 = new uint32_t[2*C2];
    rand_index(indices_l2, 2*C2, C1, zero_block);

    auto start = clock_start();
    IntFps *input = new IntFps[I];
    for(int i = 0; i < I; ++i) input[i] = IntFps(input_raw+i*B, ALICE);
    for(int i = I/2; i < I; ++i) input[i] = IntFps(input_raw+i*B, PUBLIC);

    finish_input_wire_commitment<NetIO>(party);
    double tt = time_from(start);
    std::cout << " |- input wires commitment: " << tt << ", average: " << tt/I << std::endl;

    uint64_t bytes_sent_start = netio_usage(ios, threads);

    IntFps *wire_l1 = new IntFps[C1];
    for(int i = 0; i < C1; ++i)
        wire_l1[i] = input[indices_l1[2*i]] + input[indices_l1[2*i+1]];

    start = clock_start();
    IntFps *wire_l2 = new IntFps[C2];
    for(int j = 0; j < repeat; ++j) {
        for(int i = 0; i < C2; ++i)
            wire_l2[i] = wire_l1[indices_l2[2*i]] * wire_l1[indices_l2[2*i+1]];
    }

    finish_mult_gate_commitment<NetIO>(party);

    tt = time_from(start);
    std::cout << " |- multiplication plus checking: " << tt << ", average time per gate: " << tt/C2/repeat << ", average time per wire: " << tt/C2/repeat/B << ", throughput(mgps): " << (1.0)/(tt/C2/repeat/B) << std::endl;

    uint64_t bytes_sent = netio_usage(ios, threads) - bytes_sent_start;
    std::cout << "communication overhead: " << bytes_sent <<
        ", average per gate: " << (double)bytes_sent/C2/repeat <<
        ", average per wire: " << (double)bytes_sent/C2/repeat/B << std::endl;

    uint64_t *out_wire_val = new uint64_t[B];
    std::cout << "check input mac/pec..." << std::flush;
    for(int i = 0; i < I; ++i)
        input[i].reveal(out_wire_val);
    std::cout << "correct" << std::endl;
    std::cout << "check addition mac/pec..." << std::flush;
    for(int i = 0; i < C1; ++i)
        wire_l1[i].reveal(out_wire_val);
    std::cout << "correct" << std::endl;
    std::cout << "check multiplication mac/pec..." << std::flush;
    for(int i = 0; i < C2; ++i)
        wire_l2[i].reveal(out_wire_val);
    std::cout << "correct" << std::endl;
    delete[] out_wire_val;

    if(party == ALICE) {
        for(int i = 0; i < C2; ++i) {
            int i1 = indices_l2[2*i];
            int i2 = indices_l2[2*i+1];
            int i11 = indices_l1[2*i1];
            int i12 = indices_l1[2*i1+1];
            int i21 = indices_l1[2*i2];
            int i22 = indices_l1[2*i2+1];
            for(int j = 0; j < B; ++j)
                if(wire_l2[i].value[j] != mult_mod(
                            add_mod(input_raw[i11*B+j], input_raw[i12*B+j]),
                            add_mod(input_raw[i21*B+j], input_raw[i22*B+j]))) {
                    error("circuit computation error");
                }
        }
    }

    delete[] indices_l2;
    delete[] wire_l2;

    delete[] indices_l1;
    delete[] wire_l1;

    delete[] input_raw;
    delete[] input;

    final_batch_zk_arith<NetIO>(party);
}*/

void test_protocol(NetIO **ios, int B, int num_layer, int num_gate_per_layer) {
  setup_batch_zk_arith(party, B, threads, ios);
  PRG prg;

  int num_batch_per_layer = (num_gate_per_layer + B - 1) / B;

  std::vector<std::vector<IntFps>> wires(2*num_layer+1);

  // input layer
  uint64_t *input_raw = new uint64_t[B*num_batch_per_layer];
  rand_field_element(input_raw, B*num_batch_per_layer);

  auto start = clock_start();
  wires[0].resize(num_batch_per_layer);
  for(int i = 0; i < num_batch_per_layer; ++i) wires[0][i] = IntFps(input_raw+i*B, ALICE);

  finish_input_wire_commitment<NetIO>(party);
  double tt = time_from(start);
  std::cout << " |- input wires commitment: " << tt << ", average: " << tt/num_gate_per_layer << std::endl;


  // the rest layers
  start = clock_start();
  uint64_t bytes_sent_start = netio_usage(ios, threads);
  uint32_t *indices_l1 = new uint32_t[2*num_batch_per_layer];
  uint32_t *indices_l2 = new uint32_t[2*num_batch_per_layer];
  for(int i = 0; i < num_layer; ++i) {
    rand_index(indices_l1, 2*num_batch_per_layer, (uint32_t)num_batch_per_layer, zero_block);
    rand_index(indices_l2, 2*num_batch_per_layer, (uint32_t)num_batch_per_layer, zero_block);

    wires[2*i+1].resize(num_batch_per_layer);
    for(int j = 0; j < num_batch_per_layer; ++j)
      wires[2*i+1][j] = wires[2*i][indices_l1[2*j]] + wires[2*i][indices_l1[2*j+1]];

    wires[2*i+2].resize(num_batch_per_layer);
    for(int j = 0; j < num_batch_per_layer; ++j)
      wires[2*i+2][j] = wires[2*i+1][indices_l2[2*j]] * wires[2*i+1][indices_l2[2*j+1]];
  }

  finish_mult_gate_commitment<NetIO>(party);

  tt = time_from(start);
  std::cout << " |- multiplication plus checking: " << tt << ", average time per gate: " << tt/num_layer/num_batch_per_layer << ", average time per wire: " << tt/num_layer/num_gate_per_layer << ", throughput(mgps): " << (1.0)/(tt/num_layer/num_gate_per_layer) << std::endl;

  uint64_t bytes_sent = netio_usage(ios, threads) - bytes_sent_start;
  std::cout << "communication overhead: " << bytes_sent <<
      ", average per gate: " << (double)bytes_sent/num_layer/num_batch_per_layer <<
      ", average per wire: " << (double)bytes_sent/num_layer/num_gate_per_layer << std::endl;

  uint64_t *out_wire_val = new uint64_t[B];
  std::cout << "check mac/pec..." << std::flush;
  for(int i = 0; i < num_batch_per_layer; ++i)
      wires[2*num_layer][i].reveal(out_wire_val);
  std::cout << std::endl;
  delete[] out_wire_val;

  delete[] indices_l2;
  delete[] indices_l1;
  delete[] input_raw;

  final_batch_zk_arith<NetIO>(party);
}

int main(int argc, char **argv) {
  int log_batch = 5;
  int num_layer = 5;
  int num_gate_per_layer = 100;
	if(argc < 6) {
		std::cout << "usage: [binary] PARTY PORT LOG_BATCH NUM_LAYER NUM_GATE_PER_LAYER NUM_THREADS" << std::endl;
		return -1;
	} else {
		log_batch = atoi(argv[3]);
    num_layer = atoi(argv[4]);
    num_gate_per_layer = atoi(argv[5]);
		threads = atoi(argv[6]);
	}

  parse_party_and_port(argv, &party, &port);
  NetIO **ios = new NetIO*[threads];
	for(int i = 0; i < threads; ++i)
	ios[i] = new NetIO(party == ALICE?nullptr:"127.0.0.1",port+i);

  int batch = 1 << log_batch;
  test_protocol(ios, batch, num_layer, num_gate_per_layer);

#if defined(__linux__)
	struct rusage rusage;
	if (!getrusage(RUSAGE_SELF, &rusage))
		std::cout << "[Linux]Peak resident set size: " << (size_t)rusage.ru_maxrss << std::endl;
	else std::cout << "[Linux]Query RSS failed" << std::endl;
#elif defined(__APPLE__)
	struct mach_task_basic_info info;
	mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
	if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &count) == KERN_SUCCESS)
		std::cout << "[Mac]Peak resident set size: " << (size_t)info.resident_size_max << std::endl;
	else std::cout << "[Mac]Query RSS failed" << std::endl;
#endif

  for(int i = 0; i < threads; ++i)
    delete ios[i];
  delete[] ios;

  return 0;
}
