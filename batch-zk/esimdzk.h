#pragma once

#include "batch-zk/batch-zk.h"
#include "batch-zk/circuit_description.h"
//#include "batch-zk/circuit_description_stream.h"

class ZKExtendBatch {
public:

  static CircuitDesc *circuitDesc;
  //static CircuitDescStream *circuitDescStream;

  ZKExtendBatch() {
    std::cout << "initialize esimdzk" << std::endl;
  }

  void Commit(std::vector<IntFps> &out, uint64_t *in, int num, int batch_sz, const int owner) {
    int ptr = 0;
    int cnt = 0;
    while(ptr + batch_sz < num) {
      out[cnt] = IntFps(in+ptr, owner);
      ptr += batch_sz;
      cnt++;
    }
    if(ptr < num) {
      std::vector<uint64_t> buffer(batch_sz);
      memcpy(buffer.data(), in+ptr, (num-ptr)*sizeof(uint64_t));
      memset(buffer.data()+(num-ptr), 0, (batch_sz+ptr-num)*sizeof(uint64_t));
      out[cnt] = IntFps(buffer.data(), owner);
    }
  }

  void Commit(std::vector<IntFps> &out, vector<uint64_t> &in, int num, int batch_sz, const int owner) {
    int ptr = 0;
    int cnt = 0;
    while(ptr + batch_sz < num) {
      out[cnt] = IntFps(in.data()+ptr, owner);
      ptr += batch_sz;
      cnt++;
    }
    if(ptr < num) {
      std::vector<uint64_t> buffer(batch_sz);
      memcpy(buffer.data(), in.data()+ptr, (num-ptr)*sizeof(uint64_t));
      memset(buffer.data()+(num-ptr), 0, (batch_sz+ptr-num)*sizeof(uint64_t));
      out[cnt] = IntFps(buffer.data(), owner);
    }
  }

  IntFps InnerProduct(std::vector<IntFps> &left,
                      std::vector<IntFps> &right,
                      int dimension) {
    IntFps sum = left[0] * right[0];
    for(int i = 1; i < dimension; ++i) {
      sum = sum + (left[i] * right[i]);
    }
    return sum;
  }

  void BuildCircuit() {
    circuitDesc->buildR1CS();
  }

  void BuildCircuitRandom(int num_input, int num_mult) {
    circuitDesc->buildR1CSRandom(num_input, num_mult);
  }

  // @function: prove l = Lw, r = Rw, o = Ow, 0 = Aw
  //            linearmap + multiplication
  template<typename IO>
  void ProveOnce(int party, int batch_sz, int threads, IO **ios) {
    PRG prg;
    int num_input = circuitDesc->num_input;
    int num_mult = circuitDesc->num_mult;
    int num_witness = circuitDesc->num_input + 3 * num_mult;
    int num_input_batch = (num_input + batch_sz - 1) / batch_sz;
    int num_mult_batch = (num_mult + batch_sz - 1) / batch_sz;
    int num_witness_batch = (num_witness + batch_sz - 1) / batch_sz;
    std::cout << "input gate: " << num_input << ", mult gate:" << num_mult << std::endl;
    std::cout << "input batch: " << num_input_batch << ", mult batch: " << num_mult_batch << std::endl;

    auto start_e2e = clock_start();
    auto start = clock_start();
    uint64_t start_io = netIOUsage(ios, threads);
    // set up SIMD ZK
    setup_batch_zk_arith(party, batch_sz, threads, ios);
    // get thread pool
    ThreadPool *pool = nullptr;
    if(party == ALICE)
      pool = ((ZKFpsExecPrv<IO>*)(ZKFpsExec::zk_fps_exec))->circuitExec->getThreadPool();
    else 
      pool = ((ZKFpsExecVrf<IO>*)(ZKFpsExec::zk_fps_exec))->circuitExec->getThreadPool();

    double end = time_from(start);
    std::cout << "setup simd: " << end << std::endl;
    auto start_online = clock_start();
    uint64_t setup_io = netIOUsage(ios, threads) - start_io;
    start_io = netIOUsage(ios, threads);

    // prover sample and commit tilde(rl), tilde(rr), tilde(ro), tilde(r)
    std::vector<uint64_t> tilde_vecr(batch_sz);
    if(party == ALICE) {
      prg.random_data(tilde_vecr.data(), (batch_sz-1)*sizeof(uint64_t));
      uint64_t sum = 0;
      for(int i = 0; i < batch_sz - 1; ++i) {
        tilde_vecr[i] = mod(tilde_vecr[i]);
        sum = add_mod(sum, tilde_vecr[i]); // TODO: fix in stream
      }
      tilde_vecr[batch_sz-1] = PR - sum;
    }
    IntFps tilde_vecr_commit(tilde_vecr.data(), ALICE);
    std::cout << "generate tilde r" << std::endl;

    // verifier sample vector r for random linear combination
    int len_vecr = batch_sz*num_witness_batch;
    std::vector<uint64_t> vecr(len_vecr);
    block seed;
    // TODO: shortcut
    /*if(party == ALICE) {
      ios[0]->recv_data(&seed, sizeof(block));
    } else {*/
      prg = PRG(&zero_block);
      prg.random_block(&seed, 1);
      /*ios[0]->send_data(&seed, sizeof(block));
      ios[0]->flush();*/
    //}
    prg.reseed(&seed);
    prg.random_data(vecr.data(), len_vecr*sizeof(uint64_t));
    for(int i = 0; i < len_vecr; ++i)
      vecr[i] = mod(vecr[i]);

    std::cout << "generate verifier challenge r" << std::endl;


    start = clock_start();
    // construct vector v
    // only need input wires of mult gates
    int len_vecv = batch_sz*num_witness_batch;
    // record index in vecv, index in vecr
    std::vector<std::vector<std::pair<int,int>>>
            vecv_helper(threads);

    int thread_segment_width = (2*num_mult+threads-1) / threads;
    int thread_pointer_start = 0;
    int thread_pointer_end = thread_segment_width;

    std::vector<future<void>> fut;
    for(int th = 0; th < threads-1; ++th) {
      fut.push_back(pool->enqueue([this, th,
          thread_pointer_start, thread_pointer_end, 
          num_input, len_vecv, &vecv_helper]() {
            for(int i = thread_pointer_start; i < thread_pointer_end; ++i) {
              for(int j = 0; j < circuitDesc->networkRouting[i].size(); ++j) {
                vecv_helper[th].push_back(std::make_pair(circuitDesc->networkRouting[i][j], num_input+i));
              }
            }
      }));
      thread_pointer_start = thread_pointer_end;
      thread_pointer_end += thread_segment_width;
    }
    for(int i = thread_pointer_start; i < 2*num_mult; ++i) {
      for(int j = 0; j < circuitDesc->networkRouting[i].size(); ++j) {
        vecv_helper[threads-1].push_back(std::make_pair(circuitDesc->networkRouting[i][j], num_input+i));
      }
    }
    for (auto & f : fut) f.get();

    for(int i = 1; i < threads; ++i) {
        std::move(vecv_helper[i].begin(),
                vecv_helper[i].end(),
                std::back_inserter(vecv_helper[0]));
        vecv_helper[i].clear();
    }
    std::sort(vecv_helper[0].begin(), vecv_helper[0].end());
    
    end = time_from(start);
    std::cout << "construct plaintext v: " << end << std::endl;


    // commit to l, r, o, w
    // generate public commitments of vl, vr, vo, vw
    // generate public commitments of rl, rr, ro

    start = clock_start();
    // l, r, o
    std::vector<IntFps> vec_input_commit(num_input_batch);
    std::vector<IntFps> vec_left_commit(num_mult_batch);
    std::vector<IntFps> vec_right_commit(num_mult_batch);
    std::vector<IntFps> vec_out_commit(num_mult_batch);
    Commit(vec_input_commit,
           circuitDesc->succinctWitness.data(),
           num_input, batch_sz, ALICE);
    end = time_from(start);
    std::cout << "commit to private input: " << end<< std::endl;

    start = clock_start();
    finish_input_wire_commitment<IO>(party);
    end = time_from(start);
    std::cout << "finish input commit: " << end << std::endl;

    start = clock_start();
    Commit(vec_left_commit,
           circuitDesc->succinctWitness.data()+num_input,
           num_mult, batch_sz, CIRCUIT);
    Commit(vec_right_commit,
           circuitDesc->succinctWitness.data()+num_input+num_mult,
           num_mult, batch_sz, CIRCUIT);
    Commit(vec_out_commit,
           circuitDesc->succinctWitness.data()+num_input+2*num_mult,
           num_mult, batch_sz, CIRCUIT);

    circuitDesc->clear();

    end = time_from(start);
    std::cout << "commit to l, r, o: " << end<< std::endl;

    start = clock_start();
    finish_intermediate_wire_commitment<IO>(party);
    end = time_from(start);
    std::cout << "finish intermediate commit: " << end << std::endl;

    start = clock_start();
    // rl, rr, ro
    std::vector<IntFps> vecr_commit(num_witness_batch);
    Commit(vecr_commit, vecr, len_vecr, batch_sz, PUBLIC);

    end = time_from(start);
    std::cout << "commit to r: " << end << std::endl;

    start = clock_start();
    // prove multiplication is correct o = l * r
    std::vector<uint64_t> auth(num_mult_batch);
    IntFps check;
    int pec_idx = (party==ALICE)?batch_sz:0;
    for(int i = 0; i < num_mult_batch; ++i) {
      check = (vec_left_commit[i] * vec_right_commit[i]) - vec_out_commit[i];
      auth[i] = check.value[pec_idx];
    }
    block digest[2];
    Hash::hash_once(digest, auth.data(), num_mult_batch*sizeof(uint64_t));
    end = time_from(start);
    std::cout << "finish simd multiplication check: " << end << std::endl;

    start = clock_start();
    finish_mult_gate_commitment<IO>(party);
    end = time_from(start);
    std::cout << "finish mult: " << end << std::endl;

    // opens the results for check
    /*std::vector<uint64_t> sum_to_zero(batch_sz);
    sum.reveal(sum_to_zero.data());
    uint64_t sum_plain = 0;
    for(int j = 0; j < batch_sz; ++j) {
      sum_plain = add_mod(sum_plain, sum_to_zero[j]);
    }
    if(sum_plain != 0) {
      //throw invalid_argument("check linear mapping fails");
      std::cout << "check linear mapping fails" << std::endl;
    } else 
      std::cout << "check linear mapping succeeds" << std::endl;*/
    if(party == ALICE) {
      ios[0]->send_data(&digest, 2*sizeof(block));
      ios[0]->flush();
    } else {
      block digest_recv[2];
      ios[0]->recv_data(&digest_recv, 2*sizeof(block));
      if(cmpBlock(digest, digest_recv, 2) == false) {
        throw invalid_argument("check multiplication failse");
      }
    }
    std::cout << "check result" << std::endl;

    // now start to deal with inner product v * w
    // should be free in the case of Antman
    start = clock_start();
    uint64_t mac_res[4];
    std::vector<std::vector<uint64_t>> poly_res(4);

    std::vector<uint64_t> vecv;
    int helper_start = 0;

    // vecv * veci
    helper_start = construct_vecv(vecv, vecv_helper[0], vecr,
            helper_start, 0, num_input);
    inner_product_fps<IO>(mac_res[0], poly_res[0],
        vec_input_commit.data(),
        vecv.data(), num_input_batch, batch_sz, party);

    // vecv * vecl
    helper_start = construct_vecv(vecv, vecv_helper[0], vecr,
            helper_start, num_input, num_input+num_mult);
    for(int i = 0; i < num_mult; ++i) {
        vecv[i] = add_mod(vecv[i], PR - vecr[num_input+i]);
    }
    inner_product_fps<IO>(mac_res[1], poly_res[1],
        vec_left_commit.data(),
        vecv.data(), num_mult_batch, batch_sz, party);

    // vecv * vecr
    helper_start = construct_vecv(vecv, vecv_helper[0], vecr,
            helper_start, num_input+num_mult, num_input+2*num_mult);
    for(int i = 0; i < num_mult; ++i) {
        vecv[i] = add_mod(vecv[i], PR - vecr[num_input+num_mult+i]);
    }
    inner_product_fps<IO>(mac_res[2], poly_res[2],
        vec_right_commit.data(),
        vecv.data(), num_mult_batch, batch_sz, party);

    // vecv * veco
    helper_start = construct_vecv(vecv, vecv_helper[0], vecr,
            helper_start, num_input+2*num_mult, num_input+3*num_mult);
    inner_product_fps<IO>(mac_res[3], poly_res[3],
        vec_out_commit.data(),
        vecv.data(), num_mult_batch, batch_sz, party);

    final_batch_zk_arith<IO>(party);
    std::cout << "final" << std::endl;

// TODO: add mask vector r
    if(party == ALICE) {
        for(int i = 1; i < 4; ++i) {
            mac_res[0] = add_mod(mac_res[0], mac_res[i]);
            for(int j = 0; j < 2*batch_sz-1; ++j) {
                poly_res[0][j] = add_mod(poly_res[0][j], poly_res[i][j]);
            }
        }
        ios[0]->send_data(mac_res, sizeof(uint64_t));
        ios[0]->send_data(poly_res[0].data(), (2*batch_sz-1)*sizeof(uint64_t));
        ios[0]->flush();
    } else {
        uint64_t mac_res_recv;
        std::vector<uint64_t> poly_res_recv(2*batch_sz-1);
        ios[0]->recv_data(&mac_res_recv, sizeof(uint64_t));
        ios[0]->recv_data(poly_res_recv.data(), (2*batch_sz-1)*sizeof(uint64_t));

        // TODO: verifier should check the results, now they seem to be wrong
    }
    end = time_from(start);
    std::cout << "check linear map by inner product: " << end << std::endl;



    double end_e2e = time_from(start_e2e);
    double end_online = time_from(start_online);
    uint64_t online_io = netIOUsage(ios, threads) - start_io;
    if(party == BOB) {
      ios[0]->send_data(&setup_io, sizeof(uint64_t));
      ios[0]->send_data(&online_io, sizeof(uint64_t));
    } else {
      uint64_t tmp;
      ios[0]->recv_data(&tmp, sizeof(uint64_t));
      setup_io += tmp;
      ios[0]->recv_data(&tmp, sizeof(uint64_t));
      online_io += tmp; 
    }
    std::cout << "online (excluding the buildR1CS and batch ZK setup): " << end_online << ", throughput (mgps): " << (1.0*num_mult)/end_online << std::endl;
    std::cout << "end-to-end (excluding the buildR1CS): " << end_e2e << ", throughput (mgps): " << (1.0*num_mult)/end_e2e << std::endl;
    if(party == ALICE) {
      std::cout << "online network communication (bytes): " << online_io << ", usage per gate: " << (1.0*online_io)/num_mult << std::endl;
      std::cout << "end-to-end network communication (bytes): " << (setup_io+online_io) << ", usage per gate: " << (1.0*(setup_io+online_io))/num_mult << std::endl;
    }
  }

  int construct_vecv(std::vector<uint64_t> &vecv,
                std::vector<std::pair<int,int>> &vecv_helper,
                std::vector<uint64_t> &vecr,
                int helper_start,
                int vecv_start, int vecv_end) {
    int cnt = helper_start;
    int vecv_len = vecv_end-vecv_start;
    int helper_len = vecv_helper.size();
    vecv.resize(vecv_len);
    memset(vecv.data(), 0, vecv_len*sizeof(uint64_t));
    while(vecv_helper[cnt].first < vecv_start) {
      cnt++;
      if(cnt == helper_len) return cnt;
    }
    for(int i = vecv_start, j = 0; i < vecv_end; ++i, ++j) {
      while(vecv_helper[cnt].first == i) {
        vecv[j] = add_mod(vecv[j], vecr[vecv_helper[cnt].second]);
        cnt++;
        if(cnt == helper_len) return cnt;
      }
    }
    return cnt;
  }
};
