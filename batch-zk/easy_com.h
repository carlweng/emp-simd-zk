#include "emp-tool/emp-tool.h"

class EasyCommit {public:

    EasyCommit() {

    }

    static void commit(char *dig, std::vector<std::stringstream*> &data,
            int start, int end) {
        emp::Hash hash;
        for(int i = start; i < end; ++i) {
            int size = data[i]->str().length();
            hash.put(data[i]->str().c_str(), size);
        }
        hash.digest(dig);
        hash.reset();
    }

    static void commit(char *dig, std::vector<std::stringstream*> &data) {
        emp::Hash hash;
        for(int i = 0; i < data.size(); ++i) {
            int size = data[i]->str().length();
            hash.put(data[i]->str().c_str(), size);
        }
        hash.digest(dig);
        hash.reset();
    }

    static void commit(char *dig, std::stringstream &data) {
        emp::Hash hash;
        int size = data.str().length();
        hash.put(data.str().c_str(), size);
        hash.digest(dig);
        hash.reset();
    }
};


