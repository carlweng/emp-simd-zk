#include "emp-tool/emp-tool.h"
#include "vole/vole.h"
#include "batch-zk/esimdzk.h"
#include "batch-zk/int_fp.h"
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

void test_protocol(NetIO **ios, int B, int num_layer, int num_gate_each_layer) {
  
  // streaming mode (small space) or prove_once
  ZKExtendBatch::circuitDesc = new CircuitDesc();

  ZKExtendBatch esimdzk;

  esimdzk.BuildCircuitRandom(num_gate_each_layer, num_layer*num_gate_each_layer);

  auto start = clock_start();

  esimdzk.ProveOnce(party, B, threads, ios);

  double tt = time_from(start);
  std::cout << " |- multiplication plus checking: " << tt
    << ", average time per gate: " << tt/num_layer/num_gate_each_layer
    << ", throughput(mgps): " << (1.0)/(tt/num_layer/num_gate_each_layer) << std::endl;

  delete ZKExtendBatch::circuitDesc;
}

int main(int argc, char **argv) {
  int log_batch = 5;
  int num_layer = 10;
  int log_gate_each_layer = 8;
	if(argc < 6) {
		std::cout << "usage: [binary] PARTY PORT LOG_BATCH NUM_LAYER LOG_GATE_EACH_LAYER NUM_THREADS" << std::endl;
		return -1;
	} else {
		log_batch = atoi(argv[3]);
    num_layer = atoi(argv[4]);
    log_gate_each_layer = atoi(argv[5]);
		threads = atoi(argv[6]);
	}

  parse_party_and_port(argv, &party, &port);
  NetIO **ios = new NetIO*[threads];
  for(int i = 0; i < threads; ++i)
    ios[i] = new NetIO(party == ALICE?nullptr:"127.0.0.1",port+i);

  int batch = 1 << log_batch;
  int num_gate_each_layer = 1 << log_gate_each_layer;
  test_protocol(ios, batch, num_layer, num_gate_each_layer);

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
