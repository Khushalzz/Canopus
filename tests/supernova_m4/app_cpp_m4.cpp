#include <cstdio>
#include <stdexcept>
#include <string>

struct CustomM4Error : public std::runtime_error {
    int code;
    CustomM4Error(const std::string& msg, int c) : std::runtime_error(msg), code(c) {}
};

extern "C" int cpp_dso_ctor_tag();
extern "C" int cpp_dso_compute_and_throw(int x, int should_throw);

int main() {
    int tag = cpp_dso_ctor_tag();
    int ok_val = cpp_dso_compute_and_throw(3, 0);
    int caught_code = -1;
    std::string caught_msg;
    try {
        cpp_dso_compute_and_throw(4, 1);
    } catch (const std::runtime_error& e) {
        caught_msg = e.what();
        caught_code = 777;
    }
    std::printf("ATLAS_CPP_M4 tag=0x%x ok=%d caught=%d msg=%s\n",
                tag, ok_val, caught_code, caught_msg.c_str());
    return (tag == 0x4200 && ok_val == (45 + 0x4200) && caught_code == 777 && caught_msg == "m4_cross_dso_boom") ? 0 : 1;
}
