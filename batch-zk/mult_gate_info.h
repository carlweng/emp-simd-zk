#pragma once

#include "emp-tool/emp-tool.h"
#include "batch-zk/utility.h"
#include "batch-zk/polynomial_operation.h"

class MultGateInfo {
public:

    static const int num_mac_per_gate = 4;

    int party;
    int pt_array, pt_wire, degree;
    int pt_array_x, pt_wire_x;
    int num_point_low, num_point_high;
    int pt_array_fetch, pt_value_fetch;
    int max_count;

    std::vector<uint64_t*> left;
    std::vector<uint64_t*> right;
    std::vector<uint64_t*> out;
    std::vector<uint64_t*> auth_info;
    std::vector<uint64_t*> vole_rand_val_low;
    std::vector<uint64_t*> vole_rand_val_high;

    std::vector<uint64_t*> auth_key_ver;
    std::vector<int> auth_key_ver_sz;

    // public
    uint64_t *val_sum = nullptr;
    uint64_t *auth_sum = nullptr;

    // Prover
    uint64_t X1, *Y1 = nullptr;
    uint64_t *fwa_mb = nullptr, *fwb_ma = nullptr, *mds = nullptr;

    // Verifier
    uint64_t *Z1 = nullptr;

    // seal NTT table
    seal::util::Pointer<seal::util::NTTTables> seal_ntt_table_ptr;

    MultGateInfo(int party, int degree, int threads, int num_he_ctx_slot) : party(party), degree(degree), max_count(num_he_ctx_slot) {
        num_point_low = degree + 1;
        num_point_high = 2 * num_point_low - 1;
        pt_array = 0;
        pt_wire = 0;

        pt_array_x = 0;
        pt_wire_x = 0;

        pt_array_fetch = 0;
        pt_value_fetch = 0;

        if(party == 1) resetBufPrv();
        else resetBufVer();

        val_sum = new uint64_t[num_point_high*threads];
        auth_sum = new uint64_t[2*threads];
        memset(auth_sum, 0, 2*threads*sizeof(uint64_t));
        memset(val_sum, 0, num_point_high*threads*sizeof(uint64_t));

        if(party == 1) {
            X1 = 0ULL;
            Y1 = new uint64_t[threads];
            memset(Y1, 0, threads*sizeof(uint64_t));

            fwa_mb = new uint64_t[threads*num_point_low];
            memset(fwa_mb, 0, threads*num_point_low*sizeof(uint64_t));
            fwb_ma = new uint64_t[threads*num_point_low];
            memset(fwb_ma, 0, threads*num_point_low*sizeof(uint64_t));
            mds = new uint64_t[threads];
            memset(mds, 0, threads*sizeof(uint64_t));
        } else {
            Z1 = new uint64_t[threads];
            memset(Z1, 0, threads*sizeof(uint64_t));
        }

        int coeff_count_power = int(log2((double)num_point_low) + 0.5);
        seal::MemoryPoolHandle mem_pool = seal::MemoryPoolHandle::Global();
        seal_ntt_table_ptr = seal::util::allocate<seal::util::NTTTables>(mem_pool, coeff_count_power, PR, mem_pool);
        seal::util::CreateNTTTables(coeff_count_power, 
            std::vector<seal::Modulus>{seal::Modulus(PR)}, seal_ntt_table_ptr, mem_pool);
    }

    ~MultGateInfo() {
        cleanBuf();

        if(party == 1) {
            if(Y1 != nullptr) delete[] Y1;
            if(fwa_mb != nullptr) delete[] fwa_mb;
            if(fwb_ma != nullptr) delete[] fwb_ma;
            if(mds != nullptr) delete[] mds;
        } else {
            for(int i = 0; i < auth_key_ver.size(); ++i)
                if(auth_key_ver[i] != nullptr) delete[] auth_key_ver[i];
            auth_key_ver.resize(0);
            auth_key_ver_sz.resize(0);
            if(Z1 != nullptr) delete[] Z1;
        }

        if(val_sum != nullptr) delete[] val_sum;
        if(auth_sum != nullptr) delete[] auth_sum;

        seal_ntt_table_ptr.release();
    }

    int getBufSz() {
        return pt_array * max_count + pt_wire;
    }

    void resetBufVer() {
        cleanBuf();
        /*for(int i = 0; i < auth_key_ver.size(); ++i)
            delete[] auth_key_ver[i];
        auth_key_ver.resize(0);
        auth_key_ver_sz.resize(0);*/
        auth_info.push_back(new uint64_t[num_mac_per_gate*max_count]);
        pt_array = 0;
        pt_wire = 0;
        pt_array_x = 0;
        pt_wire_x = 0;
    }

    void resetBufPrv() {
        cleanBuf();
        if(party == ALICE) {
            left.push_back(new uint64_t[num_point_low*max_count]);
            right.push_back(new uint64_t[num_point_low*max_count]);
            out.push_back(new uint64_t[num_point_high*max_count]);
            memset(out.back(), 0, num_point_high*max_count*sizeof(uint64_t));
            vole_rand_val_low.push_back(new uint64_t[max_count]);
            memset(vole_rand_val_low.back(), 0, max_count*sizeof(uint64_t));
            vole_rand_val_high.push_back(new uint64_t[max_count]);
            memset(vole_rand_val_high.back(), 0, max_count*sizeof(uint64_t));
        }
        auth_info.push_back(new uint64_t[num_mac_per_gate*max_count]);
        pt_array = 0;
        pt_wire = 0;
        pt_array_x = 0;
        pt_wire_x = 0;
    }

    void cleanBuf() {
        if(party == ALICE) {
            for(auto buf : left) {
                if(buf != nullptr) delete[] buf;
            }
            for(auto buf : right) {
                if(buf != nullptr) delete[] buf;
            }
            for(auto buf : out) {
                if(buf != nullptr) delete[] buf;
            }
        }
        for(int i = 0; i < auth_info.size(); ++i) {
            if(auth_info[i] != nullptr) delete[] auth_info[i];
        }
        auth_info.clear();
        left.clear();
        right.clear();
        out.clear();
    }

    void cleanTmpBuf() {
        if(party == ALICE) {
            for(int i = 0; i < pt_array_x; ++i) {
                delete[] vole_rand_val_low[i];
                delete[] vole_rand_val_high[i];
            }
            vole_rand_val_low.resize(0);
            vole_rand_val_high.resize(0);
        }
        pt_array_x = 0;
        pt_wire_x = 0;
    }

    /**
     * @brief prover store IT-PACs and wire values of mult gates
     * 
     * @param left_ 
     * @param right_ 
     * @param out_ 
     * @param auth_left 
     * @param auth_right 
     * @param auth_out_low 
     * @param auth_out_high 
     * @param vole_rand_val_low_ 
     * @param vole_rand_val_high_ 
     * @return true 
     * @return false 
     */
    bool insert(const uint64_t *left_, const uint64_t *right_, const uint64_t *out_,
            uint64_t auth_left, uint64_t auth_right,
            uint64_t auth_out_low, uint64_t auth_out_high,
            uint64_t vole_rand_val_low_, uint64_t vole_rand_val_high_) {
        memcpy(left[pt_array]+pt_wire*num_point_low, left_, num_point_low*sizeof(uint64_t));
        memcpy(right[pt_array]+pt_wire*num_point_low, right_, num_point_low*sizeof(uint64_t));
        memcpy(out[pt_array]+pt_wire*num_point_high, out_, num_point_low*sizeof(uint64_t));
        auth_info[pt_array][pt_wire*num_mac_per_gate] = auth_left;
        auth_info[pt_array][pt_wire*num_mac_per_gate+1] = auth_right;
        auth_info[pt_array][pt_wire*num_mac_per_gate+2] = auth_out_low;
        auth_info[pt_array][pt_wire*num_mac_per_gate+3] = auth_out_high;
        vole_rand_val_low[pt_array_x][pt_wire_x] = vole_rand_val_low_;
        vole_rand_val_high[pt_array_x][pt_wire_x] = vole_rand_val_high_;
        pt_wire++;
        pt_wire_x++;

        if(pt_wire == max_count) {
            left.push_back(new uint64_t[num_point_low*max_count]);
            right.push_back(new uint64_t[num_point_low*max_count]);
            out.push_back(new uint64_t[num_point_high*max_count]);
            //memset(out.back(), 0, num_point_high*max_count*sizeof(uint64_t));
            auth_info.push_back(new uint64_t[num_mac_per_gate*max_count]);
            vole_rand_val_low.push_back(new uint64_t[max_count]);
            //memset(vole_rand_val_low.back(), 0, max_count*sizeof(uint64_t));
            vole_rand_val_high.push_back(new uint64_t[max_count]);
            //memset(vole_rand_val_high.back(), 0, max_count*sizeof(uint64_t));
            pt_wire = 0;
            pt_wire_x = 0;
            pt_array++;
            pt_array_x++;
            if(pt_array_x == array_batch_limit) {
                return true;
            }
        }
        return false;
    }

    void outWirePolyGen(ThreadPool *pool, int threads, int log_num_point) {
        vector<future<void>> fut;
        int this_array = pt_array_x;
        if(pt_wire_x > 0) this_array++;
        if(this_array == 0) return;
        int array_n_each_thread = (this_array+threads-1) / threads;
        int start = pt_array - pt_array_x, end = min(start+array_n_each_thread, start+this_array);

        for(int i = 0; i < threads-1; ++i) {
            if(start >= this_array) {start = end = this_array; break;}
            fut.push_back(pool->enqueue([this, log_num_point, start, end]() {
                for(int i = start; i < end; ++i) {
                    int k = 0, h = 0;
                    for(int j = 0; j < ((i==pt_array)?pt_wire_x:max_count); ++j) {
                        polynomial_multiply_point_shift_only(
                                out[i]+k+num_point_low,
                                left[i]+h, right[i]+h, log_num_point, *seal_ntt_table_ptr);
                        k += num_point_high;
                        h += num_point_low;
                    }
                }
            }));
            start = end;
            end = min(start+array_n_each_thread, start+this_array);
        }

        for(int i = start; i < end; ++i) {
            int k = 0, h = 0;
            for(int j = 0; j < ((i==pt_array)?pt_wire_x:max_count); ++j) {
                polynomial_multiply_point_shift_only(
                        out[i]+k+num_point_low,
                        left[i]+h, right[i]+h, log_num_point, *seal_ntt_table_ptr);
                k += num_point_high;
                h += num_point_low;
            }
        }
    }

    bool insert(uint64_t auth_left, uint64_t auth_right,
            uint64_t auth_out_low, uint64_t auth_out_high) {
        auth_info[pt_array][pt_wire*num_mac_per_gate] = auth_left;
        auth_info[pt_array][pt_wire*num_mac_per_gate+1] = auth_right;
        auth_info[pt_array][pt_wire*num_mac_per_gate+2] = auth_out_low;
        auth_info[pt_array][pt_wire*num_mac_per_gate+3] = auth_out_high;
        pt_wire++;

        if(pt_wire == max_count) {
            auth_info.push_back(new uint64_t[num_mac_per_gate*max_count]);
            pt_wire = 0;
            pt_array++;
            if(pt_array%array_batch_limit == 0) {
                return true;
            }
        }
        return false;
    }

    void insert(const uint64_t *vole_buf, int len) {
        auth_key_ver.push_back(new uint64_t[len]);
        auth_key_ver_sz.push_back(len);
        memcpy(auth_key_ver.back(), vole_buf, len*sizeof(uint64_t));
    }

    void getNextPecUpdate(uint64_t &mac_low, uint64_t &mac_high,
            uint64_t diff_low, uint64_t diff_high) {
        mac_low = auth_key_ver[pt_array_fetch][pt_value_fetch];
        mac_low = add_mod(mac_low, PR - diff_low);
        auth_key_ver[pt_array_fetch][pt_value_fetch] = mac_low;
        mac_high = auth_key_ver[pt_array_fetch][pt_value_fetch+1];
        mac_high = add_mod(mac_high, PR - diff_high);
        auth_key_ver[pt_array_fetch][pt_value_fetch+1] = mac_high;
        pt_value_fetch += 2;

        if(pt_value_fetch >= auth_key_ver_sz[pt_array_fetch]) {
            pt_array_fetch++;
            pt_value_fetch = 0;
        }
    }

    void compute_auth_send(
            uint64_t *val_sum_this, uint64_t *auth_sum_this,
            uint64_t *fwa_mb, uint64_t *fwb_ma,
            uint64_t *coefficient0, uint64_t *coefficient1,
            int start, int end, int th) {
        int s = start * max_count;
        for(int i = start; i < end; ++i) {
            int k = 0, h = 0;
            for(int j = 0; j < ((i==pt_array)?pt_wire:max_count); ++j) {
                for(int r = 0; r < num_point_high; ++r)
                    val_sum_this[r] = add_mod(val_sum_this[r],
                            mult_mod(out[i][k++], coefficient0[s]));

                uint64_t ma = auth_info[i][j*num_mac_per_gate];
                uint64_t mb = auth_info[i][j*num_mac_per_gate+1];
                uint64_t mc = auth_info[i][j*num_mac_per_gate+2];
                uint64_t md = auth_info[i][j*num_mac_per_gate+3];

                auth_sum_this[0] = add_mod(auth_sum_this[0],
                        mult_mod(mc, coefficient0[s]));
                auth_sum_this[1] = add_mod(auth_sum_this[1],
                        mult_mod(md, coefficient0[s]));

                //uint64_t fwa = 0, fwb = 0;
                uint64_t ma_c1 = mult_mod(ma, coefficient1[s]);
                uint64_t mb_c1 = mult_mod(mb, coefficient1[s]);
                for(int l = 0; l < num_point_low; ++l) { // TODO ntt?
                    fwa_mb[l] = add_mod(fwa_mb[l],
                            mult_mod(left[i][h+l], mb_c1));
                    fwb_ma[l] = add_mod(fwb_ma[l],
                            mult_mod(right[i][h+l], ma_c1));
                }

                h += num_point_low;
                Y1[th] = add_mod(Y1[th],
                        mult_mod(mult_mod(ma, mb), coefficient1[s]));
                mds[th] = add_mod(mds[th], mult_mod(md, coefficient1[s]));
                s++;
            }
        }
    }

    // multi-threading
    void compressSend(block seed0, block seed1,
            ThreadPool *pool, int threads) {
        int num = max_count*pt_array + pt_wire;
        if(num == 0) return;
        uint64_t *coefficient0 = new uint64_t[((num+1)>>1)<<1];
        uint64_t *coefficient1 = new uint64_t[((num+1)>>1)<<1];
        coefficient_gen_from_seed(coefficient0, seed0, ((num+1)>>1)<<1);
        coefficient_gen_from_seed(coefficient1, seed1, ((num+1)>>1)<<1);

        vector<future<void>> fut;
        int array_n_each_thread = (pt_array+threads) / threads;
        int start = 0, end = min(array_n_each_thread, pt_array+1);

        for(int th = 0; th < threads-1; ++th) {
            uint64_t *val_sum_this = val_sum + th * num_point_high;
            uint64_t *auth_sum_this = auth_sum + th * 2;
            uint64_t *fwa_mb_this = fwa_mb + th * num_point_low;
            uint64_t *fwb_ma_this = fwb_ma + th * num_point_low;
            if(start >= pt_array+1) {start = end = pt_array+1; break;}
            fut.push_back(pool->enqueue([this, val_sum_this, auth_sum_this, fwa_mb_this, fwb_ma_this, coefficient0, coefficient1, start, end, th]() {
                compute_auth_send(val_sum_this, auth_sum_this, fwa_mb_this, fwb_ma_this, coefficient0, coefficient1, start, end, th);
            }));
            start = end;
            end = min(start+array_n_each_thread, pt_array+1);
        }

        uint64_t *val_sum_this = val_sum + (threads-1) * num_point_high;
        uint64_t *auth_sum_this = auth_sum + (threads-1) * 2;
        uint64_t *fwa_mb_this = fwa_mb + (threads-1) * num_point_low;
        uint64_t *fwb_ma_this = fwb_ma + (threads-1) * num_point_low;
        compute_auth_send(val_sum_this, auth_sum_this, fwa_mb_this, fwb_ma_this, coefficient0, coefficient1, start, end, threads-1);

        for(auto &f : fut) f.get();

        delete[] coefficient0;
        delete[] coefficient1;

        resetBufPrv();
    }

    template<typename IO>
    void compressSendFinal(uint64_t *lag_basis_low, IO *io, int threads) {
        for(int i = 1; i < threads; ++i) {
            for(int j = 0; j < num_point_high; ++j)
                val_sum[j] = add_mod(val_sum[j], val_sum[i*num_point_high+j]);
            for(int j = 0; j < num_point_low; ++j) {
                fwa_mb[j] = add_mod(fwa_mb[j], fwa_mb[i*num_point_low+j]);
                fwb_ma[j] = add_mod(fwb_ma[j], fwb_ma[i*num_point_low+j]);
            }
            auth_sum[0] = add_mod(auth_sum[0], auth_sum[i*2]);
            auth_sum[1] = add_mod(auth_sum[1], auth_sum[i*2+1]);
            //X1[0] = add_mod(X1[0], X1[i]);
            Y1[0] = add_mod(Y1[0], Y1[i]);
            mds[0] = add_mod(mds[0], mds[i]);
        }
        for(int j = 0; j < num_point_low; ++j) {
            fwa_mb[j] = mult_mod(fwa_mb[j], lag_basis_low[j]);
            fwb_ma[j] = mult_mod(fwb_ma[j], lag_basis_low[j]);
        }
        for(int j = 1; j < num_point_low; ++j) {
            fwa_mb[0] = add_mod(fwa_mb[0], fwa_mb[j]);
            fwb_ma[0] = add_mod(fwb_ma[0], fwb_ma[j]);
        }
        X1 = add_mod(mds[0], PR - add_mod(fwa_mb[0], fwb_ma[0]));

        io->send_data(val_sum, num_point_high*sizeof(uint64_t));
        io->send_data(auth_sum, 2*sizeof(uint64_t));
        io->send_data(&X1, sizeof(uint64_t));
        io->send_data(Y1, sizeof(uint64_t));
        io->flush();
    }

    void compressRecv(block seed0, block seed1,
            uint64_t delta, ThreadPool *pool, int threads) {
        int num = max_count*pt_array + pt_wire;
        if(num == 0) return;
        uint64_t *coefficient0 = new uint64_t[((num+1)>>1)<<1];
        uint64_t *coefficient1 = new uint64_t[((num+1)>>1)<<1];
        coefficient_gen_from_seed(coefficient0, seed0, ((num+1)>>1)<<1);
        coefficient_gen_from_seed(coefficient1, seed1, ((num+1)>>1)<<1);

        vector<future<void>> fut;
        int array_n_each_thread = (pt_array+threads) / threads;
        int start = 0, end = min(array_n_each_thread, pt_array+1);

        for(int th = 0; th < threads-1; ++th) {
            uint64_t *auth_sum_this = auth_sum + th * 2;
            if(start >= pt_array+1) {start = end = pt_array+1; break;}
            fut.push_back(pool->enqueue([this, auth_sum_this, coefficient0, coefficient1, delta, start, end, th]() {

                int s = start * max_count;
                for(int i = start; i < end; ++i) {
                    for(int j = 0; j < ((i==pt_array)?pt_wire:max_count); ++j) {
                        uint64_t ka = auth_info[i][j*num_mac_per_gate];
                        uint64_t kb = auth_info[i][j*num_mac_per_gate+1];
                        uint64_t kc = auth_info[i][j*num_mac_per_gate+2];
                        uint64_t kd = auth_info[i][j*num_mac_per_gate+3];

                        auth_sum_this[0] = add_mod(auth_sum_this[0],
                                mult_mod(kc, coefficient0[s]));
                        auth_sum_this[1] = add_mod(auth_sum_this[1],
                                mult_mod(kd, coefficient0[s]));

                        uint64_t t = add_mod(mult_mod(ka, kb),
                                mult_mod(kd, delta));
                        Z1[th] = add_mod(Z1[th], mult_mod(t, coefficient1[s]));

                        s++;
                    }
                }
            }));
            start = end;
            end = min(start+array_n_each_thread, pt_array+1);
        }
        int s = start * max_count;
        uint64_t *auth_sum_this = auth_sum + (threads-1) * 2;
        for(int i = start; i < end; ++i) {
            for(int j = 0; j < ((i==pt_array)?pt_wire:max_count); ++j) {
                uint64_t ka = auth_info[i][j*num_mac_per_gate];
                uint64_t kb = auth_info[i][j*num_mac_per_gate+1];
                uint64_t kc = auth_info[i][j*num_mac_per_gate+2];
                uint64_t kd = auth_info[i][j*num_mac_per_gate+3];

                auth_sum_this[0] = add_mod(auth_sum_this[0],
                        mult_mod(kc, coefficient0[s]));
                auth_sum_this[1] = add_mod(auth_sum_this[1],
                        mult_mod(kd, coefficient0[s]));

                uint64_t t = add_mod(mult_mod(ka, kb),
                        mult_mod(kd, delta));
                Z1[threads-1] = add_mod(Z1[threads-1], mult_mod(t, coefficient1[s]));

                s++;
            }
        }

        for(auto &f : fut) f.get();

        delete[] coefficient0;
        delete[] coefficient1;

        resetBufVer();
    }

    template<typename IO>
    void compressRecvFinal(uint64_t *lag_basis_low, uint64_t *lag_basis_high,
            uint64_t delta, IO *io, int threads) {
        for(int i = 1; i < threads; ++i) {
            auth_sum[0] = add_mod(auth_sum[0], auth_sum[i*2]);
            auth_sum[1] = add_mod(auth_sum[1], auth_sum[i*2+1]);

            Z1[0] = add_mod(Z1[0], Z1[i]);
        }

        uint64_t mac_sum[2];
        uint64_t X, Y;
        io->recv_data(val_sum, num_point_high*sizeof(uint64_t));
        io->recv_data(mac_sum, 2*sizeof(uint64_t));
        io->recv_data(&X, sizeof(uint64_t));
        io->recv_data(&Y, sizeof(uint64_t));

        uint64_t pe_sum[2];
        pe_sum[0] = pe_sum[1] = 0;

        for(int i = 0; i < num_point_low; ++i)
            pe_sum[0] = add_mod(pe_sum[0],
                    mult_mod(val_sum[i], lag_basis_low[i]));
        for(int i = 0; i < num_point_high; ++i)
            pe_sum[1] = add_mod(pe_sum[1],
                    mult_mod(val_sum[i], lag_basis_high[i]));

        for(int i = 0; i < 2; ++i) {
            uint64_t t = mult_mod(pe_sum[i], delta);
            t = add_mod(t, auth_sum[i]);
            std::cout << "CheckEquality(poly consistency): " <<
                ((t==mac_sum[i])?"correct":"wrong") << std::endl;
        }

        X = mult_mod(X, delta);
        Y = add_mod(X, Y);

        std::cout << "CheckEquality(mult consistency): " <<
            ((Z1[0]==Y)?"correct":"wrong") << std::endl;
    }

    void InnerProductPlainPrv(uint64_t &mac_res,
            std::vector<uint64_t> &poly_res,
            std::vector<uint64_t> &mac,
            std::vector<uint64_t> &lhs,
            uint64_t *rhs,
            uint64_t *lag_basis_low,
            int log_num_point,
            ThreadPool *pool,
            int threads) {
        std::size_t num_batch = mac.size();
        std::vector<uint64_t> fy(num_batch);

        poly_res.resize(num_point_high);
        memset(poly_res.data(), 0, num_point_high*sizeof(uint64_t));
        mac_res = 0;

        vector<future<void>> fut;

        // compute f_y()*mac
        // prover compute f_x() * f_y()
        std::vector<uint64_t> mac_res_buf(threads-1);
        std::vector<std::vector<uint64_t>> poly_res_buf(threads-1);
        int poly_n_each_thread = (num_batch + threads - 1)/threads;
        int start = 0, end = poly_n_each_thread;
        int thread_usage = 0;
        for(int th = 0; th < threads - 1; ++th) {
            if(start >= num_batch) break;
            thread_usage++;
            fut.push_back(pool->enqueue([this, start, end, th,
                    &poly_res_buf, &lhs, rhs, &mac_res_buf, mac,
                    log_num_point, lag_basis_low]() {
                std::size_t cnt = start * num_point_low;;
                std::vector<uint64_t> poly_res_tmp(
                        num_point_high);
                poly_res_buf[th].resize(num_point_high);
                memset(poly_res_buf[th].data(), 0,
                        num_point_high*sizeof(uint64_t));
                mac_res_buf[th] = 0;
                for(int i = start; i < end; ++i) {
                    polynomial_multiply_point(
                            poly_res_tmp.data(),
                            lhs.data()+cnt, rhs+cnt,
                            log_num_point, *seal_ntt_table_ptr);
                    for(int j = 0; j < num_point_high; ++j) {
                        poly_res_buf[th][j] = add_mod(
                                poly_res_buf[th][j],
                                poly_res_tmp[j]);
                    }

                    uint64_t sum = mult_mod(rhs[cnt++],
                            lag_basis_low[0]);
                    for(int j = 1; j < num_point_low; ++j) {
                        sum = add_mod(sum, mult_mod(rhs[cnt++],
                                lag_basis_low[j]));
                    }
                    mac_res_buf[th] = add_mod(mac_res_buf[th],
                            mult_mod(mac[i], sum));
                }
            }));

            start = end;
            end += poly_n_each_thread;
            if(end > num_batch) end = num_batch;
        }
        end = num_batch;
        std::vector<uint64_t> poly_res_tmp(
                num_point_high);
        std::size_t cnt = start * num_point_low;

        for(int i = start; i < end; ++i) {
            polynomial_multiply_point(poly_res_tmp.data(),
                    lhs.data()+cnt, rhs+cnt,
                    log_num_point, *seal_ntt_table_ptr);
            for(int j = 0; j < num_point_high; ++j) {
                poly_res[j] = add_mod(poly_res[j], poly_res_tmp[j]);
            }

            uint64_t sum = mult_mod(rhs[cnt++], lag_basis_low[0]);
            for(int j = 1; j < num_point_low; ++j) {
                sum = add_mod(sum, mult_mod(rhs[cnt++],
                        lag_basis_low[j]));
            }
            mac_res = add_mod(mac_res,
                    mult_mod(sum, mac[i]));
        }

        for(auto &f : fut) f.get();

        // aggregate results
        for(int i = 0; i < thread_usage; ++i) {
            mac_res = add_mod(mac_res, mac_res_buf[i]);
            for(int j = 0; j < num_point_high; ++j) {
                poly_res[j] = add_mod(poly_res[j],
                        poly_res_buf[i][j]);
            }
        }
    }

    void InnerProductPlainVrf(uint64_t &mac_res,
            std::vector<uint64_t> &mac,
            uint64_t *rhs,
            uint64_t *lag_basis_low,
            ThreadPool *pool,
            int threads) {
        std::size_t num_batch = mac.size();
        std::vector<uint64_t> fy(num_batch);

        std::vector<uint64_t> mac_res_buf(threads-1);
        mac_res = 0;

        vector<future<void>> fut;

        // compute f_y()*mac
        // prover compute f_x() * f_y()
        std::size_t poly_n_each_thread =
                (num_batch+threads-1)/threads;
        std::size_t start = 0, end = poly_n_each_thread;
        int thread_usage = 0;
        for(int th = 0; th < threads-1; ++th) {
            if(start >= num_batch) break;
            thread_usage++;
            fut.push_back(pool->enqueue([this, start, end, th,
                    &mac_res_buf, &mac, rhs, lag_basis_low]() {
                mac_res_buf[th] = 0;
                std::size_t cnt = start * num_point_low;
                for(int i = start; i < end; ++i) {
                    uint64_t sum = mult_mod(rhs[cnt++],
                            lag_basis_low[0]);
                    for(int j = 1; j < num_point_low; ++j) {
                        sum = add_mod(sum, mult_mod(rhs[cnt++],
                                lag_basis_low[j]));
                    }
                    mac_res_buf[th] = add_mod(mac_res_buf[th],
                            mult_mod(sum, mac[i]));
                }               

            }));
            start = end;
            end += poly_n_each_thread;
            if(end > num_batch) end = num_batch;
        }
        end = num_batch;
        std::size_t cnt = start * num_point_low;
        for(int i = start; i < end; ++i) {
            uint64_t sum = rhs[cnt++];
            for(int j = 0; j < num_point_low; ++j) {
                sum = add_mod(sum, mult_mod(rhs[cnt++],
                        lag_basis_low[j]));
            }
            mac_res = add_mod(mac_res, sum);
        }

        for(auto &f : fut) f.get();

        // aggregate results
        for(int i = 0; i < thread_usage; ++i) {
            mac_res = add_mod(mac_res, mac_res_buf[i]);
        }
    }

    // debug only
    template<typename IO>
    void validity(uint64_t *lag_basis_low, uint64_t *lag_basis_high,
            uint64_t delta, IO *io) {
        if(party == ALICE) {
            for(int j = 0; j <= pt_array; ++j) {
                int cnt = (j==pt_array)?pt_wire:max_count;
                for(int i = 0; i < cnt; ++i) {
                    io->send_data(out[j]+i*num_point_high, num_point_high*sizeof(uint64_t));
                    io->send_data(auth_info[j]+i*4+2, 2*sizeof(uint64_t));
                }
            }
        } else {
            uint64_t *dat = new uint64_t[num_point_high];
            uint64_t mac[2];
            for(int j = 0; j <= pt_array; ++j) {
                int cnt = (j==pt_array)?pt_wire:max_count;
                bool flg = true;
                for(int i = 0; i < cnt; ++i) {
                    io->recv_data(dat, num_point_high*sizeof(uint64_t));
                    io->recv_data(mac, 2*sizeof(uint64_t));
                    uint64_t key_low = auth_info[j][i*4+2];
                    uint64_t key_high = auth_info[j][i*4+3];
                    uint64_t t = 0ULL;
                    for(int k = 0; k < num_point_low; ++k)
                        t = add_mod(t, mult_mod(lag_basis_low[k], dat[k]));
                    t = mult_mod(t, delta);
                    if(add_mod(t, key_low) != mac[0])
                        std::cout << "low error" << std::endl;
                    t = 0ULL;
                    for(int k = 0; k < num_point_high; ++k)
                        t = add_mod(t, mult_mod(lag_basis_high[k], dat[k]));
                    t = mult_mod(t, delta);
                    if(add_mod(t, key_high) != mac[1]) {
                        flg = false;
                        //std::cout << "high error: " << j << " " << i << " " << std::flush;
                    }
                }
                if(flg) std::cout << "right: " << j << std::endl;
                else std::cout << "wrong: " << j << std::endl;
            }
            delete[] dat;
        }
    }
};
