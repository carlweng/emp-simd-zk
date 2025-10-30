#pragma once

#include "emp-tool/emp-tool.h"
#include "batch-zk/auth_he.h"
#include "batch-zk/lagrange.h"
#include "batch-zk/easy_com.h"

template<typename IO>
class Auth {
public:
    int party, num_batch, log_num_batch_ceil;
    uint64_t root;
    AuthHe auth_he;
    std::vector<std::stringstream*> ope_encrypted;
    std::vector<std::stringstream> ss_lag_basis;
    std::vector<std::vector<uint64_t>> ope_plain;

    int cnt_buf;
    int pt_ope_array, pt_ope_val;
    uint64_t *wire_val_buf = nullptr;
    uint64_t *vole_rand_val_buf = nullptr;
    uint64_t *lag_basis = nullptr;

    std::stringstream ss_sk;
    char dig_sk[emp::Hash::DIGEST_SIZE];

    // prover constructor
    Auth(int party, int num_batch, uint64_t root, IO *io) :
        party(party), num_batch(num_batch), root(root) {
        log_num_batch_ceil = (int)log2(num_batch);
        if((1<<(int)log2(num_batch)) < num_batch)
            log_num_batch_ceil += 1;
        ss_lag_basis.resize(num_batch);
        recv(ss_lag_basis, io);
        auth_he.proverSetLagBasisCtx(ss_lag_basis, num_batch);

        wire_val_buf = new uint64_t[auth_he.n*num_batch];
        vole_rand_val_buf = new uint64_t[auth_he.n];
        cnt_buf = 0;

        io->recv_data(dig_sk, emp::Hash::DIGEST_SIZE);
    }

    // verifier constructor
    Auth(int party, int num_batch, uint64_t lambda, uint64_t root,
            IO *io) :
        party(party), num_batch(num_batch), root(root) {
        log_num_batch_ceil = (int)log2(num_batch);
        if((1<<(int)log2(num_batch)) < num_batch)
            log_num_batch_ceil += 1;
        std::vector<std::stringstream> ss;
        auto start = clock_start();
        Lagrange lagrange(num_batch, log_num_batch_ceil, root);
        lag_basis = new uint64_t[num_batch];
        lagrange.lagBasis(lag_basis, lambda);
        auth_he.verifierEnc(ss, lag_basis, num_batch);
        std::cout << " |- compute and encrypt lagrange basis: " << time_from(start) << std::endl;
        send(ss, io);

        auth_he.verifierSk(ss_sk);
        EasyCommit::commit(dig_sk, ss_sk);
        io->send_data(dig_sk, emp::Hash::DIGEST_SIZE);
    }

    ~Auth() {
        if(wire_val_buf != nullptr) delete[] wire_val_buf;
        if(vole_rand_val_buf != nullptr) delete[] vole_rand_val_buf;
        if(lag_basis != nullptr) delete[] lag_basis;
    }

    void pecCom(const uint64_t *wire_val, uint64_t vole_rand_val) {
        memcpy(wire_val_buf+cnt_buf*num_batch, wire_val,
                num_batch*sizeof(uint64_t));
        vole_rand_val_buf[cnt_buf] = vole_rand_val;
        cnt_buf++;
        if(cnt_buf == auth_he.n) {
            ope_encrypted.push_back(new std::stringstream);
            auth_he.proverCommit(*ope_encrypted.back(),
                    wire_val_buf, vole_rand_val_buf, num_batch, auth_he.n);
            cnt_buf = 0;
        }
    }

    void pecComFinal() {
        if(cnt_buf != 0) {
            ope_encrypted.push_back(new std::stringstream);
            auth_he.proverCommit(*ope_encrypted.back(),
                    wire_val_buf, vole_rand_val_buf, num_batch, cnt_buf);
            cnt_buf = 0;
        }
    }

    // commit to ciphertexts and send commitments
    void pecComCom(char *dig) {
        EasyCommit::commit(dig, ope_encrypted);
    }

    // open to the commitments to ciphertexts
    void pecComOpen(IO *io, uint64_t &lambda) {
        int sz;
        char dig[emp::Hash::DIGEST_SIZE];
        if(party == ALICE) {
            auto start = clock_start();
            // sends the commitment of evaluated HE ciphertexts
            pecComCom(dig);
            io->send_data(dig, emp::Hash::DIGEST_SIZE);
            io->flush();
            std::cout << "  |- hash ciphertext: " << time_from(start) << std::endl;

            // receives HE seed and lambda
            auth_he.seed.resize(4);
            io->recv_data(auth_he.seed.data(), 4*sizeof(uint64_t));
            io->recv_data(&lambda, sizeof(uint64_t));

            // receives HE secret key
            int sz_sk;
            io->recv_data(&sz_sk, sizeof(int));
            char *str_sk = new char[sz_sk+1];
            io->recv_data(str_sk, sz_sk);
            std::string str(str_sk, sz_sk);
            delete[] str_sk;
            ss_sk << str;
            EasyCommit::commit(dig, ss_sk);
            if(memcmp(dig, dig_sk, emp::Hash::DIGEST_SIZE) != 0)
                std::cout << "secret key is not consistent with commitment" << std::endl;
            auth_he.sk.load(ss_sk, auth_he.bgv_params); // TODO why
            //auth_he.proverSk(ss_sk);

            // re-encrypt same data using seed and secret key
            // compare them with ctx received earlier
            start = clock_start();
            std::vector<std::stringstream> ss;
            Lagrange lagrange(num_batch, log_num_batch_ceil, root);
            lag_basis = new uint64_t[num_batch];
            lagrange.lagBasis(lag_basis, lambda);
            auth_he.verifierEnc(ss, lag_basis, num_batch);
            bool correct_ctx = true;
            for(int i = 0; i < num_batch; ++i) {
                //std::stringstream s_cmp;
                //auth_he.lag_basis_ctx[i].save(s_cmp, false);
                if(ss[i].str().size() != ss_lag_basis[i].str().size())
                    std::cout << "he ciphertext size error" << std::endl;
                auto size = ss[i].str().size();
                if(memcmp(ss[i].str().c_str(), ss_lag_basis[i].str().c_str(), size) != 0)
                    correct_ctx = false;
                ss_lag_basis[i].str("");
            }
            ss_lag_basis.resize(0);
            if(!correct_ctx)
                std::cout << "[error] he ciphertext not consistent with seed and sk" << std::endl;
            std::cout << "  |- check ciphertext: " << time_from(start) << std::endl;

            // send evaluated ciphertexts
            start = clock_start();
            sz = ope_encrypted.size();
            io->send_data(&sz, sizeof(int));
            if(sz != 0)
                send(ope_encrypted, io); // TODO compress
            io->flush();
            std::cout << "  |- send ciphertext: " << time_from(start) << std::endl;
        } else {
            // receive commitment of evaluated HE ciphertexts
            io->recv_data(dig, emp::Hash::DIGEST_SIZE);

            // send HE seed, lambda, secret key
            io->send_data(auth_he.seed.data(), 4*sizeof(uint64_t));
            io->send_data(&lambda, sizeof(uint64_t));
            int sz_sk = ss_sk.str().size();
            io->send_data(&sz_sk, sizeof(int));
            io->send_data(ss_sk.str().c_str(), sz_sk);
            io->flush();

            auto start = clock_start();
            // receive evaluated ciphertexts, verify commitments
            io->recv_data(&sz, sizeof(int));
            for(int i = 0; i < sz; ++i)
                ope_encrypted.push_back(new std::stringstream);
            if(sz != 0) {
                recv(ope_encrypted, io);
                std::cout << "  |- receive ciphertext: " << time_from(start) << std::endl;
                start = clock_start();
                pecOpen(ope_plain, sz);
                std::cout << "  |- decrypt ciphertext: " << time_from(start) << std::endl;
            }

            start = clock_start();
            char dig2[emp::Hash::DIGEST_SIZE];
            pecComCom(dig2);
            if(memcmp(dig, dig2, emp::Hash::DIGEST_SIZE) != 0)
                error("prover break commitments\n");
            std::cout << "  |- check ciphertext commitment: " << time_from(start) << std::endl;

            // destroy ope_encrypted
            for(int i = 0; i < sz; ++i) {
                ope_encrypted[i]->str(""); // TODO correct?
                delete ope_encrypted[i];
            }
            ope_encrypted.resize(0);

            pt_ope_array = 0;
            pt_ope_val = 0;
        }
    }

    void pecOpen(std::vector<std::vector<uint64_t>> &ope_val, int num_ope) {
        ope_val.resize(num_ope);
        for(int i = 0; i < num_ope; ++i)
            auth_he.verifierDecrypt(ope_val[i], *ope_encrypted[i]);
    }

    void nextPec(uint64_t &pec) {
        pec = ope_plain[pt_ope_array][pt_ope_val];
        pt_ope_val++;
        if(pt_ope_val == ope_plain[pt_ope_array].size()) {
            pt_ope_array++;
            pt_ope_val = 0;
        }
    }

    void send(std::stringstream &ss, IO *io) {
        int len_msg = ss.str().length();
        io->send_data(&len_msg, sizeof(int));
        io->send_data(ss.str().c_str(), len_msg);
    }

    void send(std::vector<std::stringstream> &ss, IO *io) {
        int len_msg = ss[0].str().length();
        io->send_data(&len_msg, sizeof(int));
        for(int i = 0; i < ss.size(); ++i) {
            if(ss[i].str().length() != len_msg) error("msg length error");
            io->send_data(ss[i].str().c_str(), len_msg);
        }
    }

    void send(std::vector<std::stringstream*> &ss, IO *io) {
        int len_msg = ss[0]->str().length();
        io->send_data(&len_msg, sizeof(int));
        for(int i = 0; i < ss.size(); ++i) {
            if(ss[i]->str().length() != len_msg) error("msg length error");
            io->send_data(ss[i]->str().c_str(), len_msg);
        }
    }

    void recv(std::stringstream &ss, IO *io) {
        int len_msg = 0;
        io->recv_data(&len_msg, sizeof(int));
        char *msg = new char[len_msg+1];
        io->recv_data(msg, len_msg);
        std::string str(msg, len_msg);
        ss << str;
        delete[] msg;
    }

    void recv(std::vector<std::stringstream> &ss, IO *io) {
        int len_msg = 0;
        io->recv_data(&len_msg, sizeof(int));
        char *msg = new char[len_msg+1];
        for(int i = 0; i < ss.size(); ++i) {
            io->recv_data(msg, len_msg);
            std::string str(msg, len_msg);
            ss[i] << str;
        }
        delete[] msg;
    }

    void recv(std::vector<std::stringstream*> &ss, IO *io) {
        int len_msg = 0;
        io->recv_data(&len_msg, sizeof(int));
        char *msg = new char[len_msg+1];
        for(int i = 0; i < ss.size(); ++i) {
            io->recv_data(msg, len_msg);
            std::string str(msg, len_msg);
            *ss[i] << str;
        }
        delete[] msg;
    }
};
