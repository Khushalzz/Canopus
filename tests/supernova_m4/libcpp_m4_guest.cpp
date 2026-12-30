#include <stdexcept>
#include <string>
#include <vector>
#include <cstdint>

struct CustomM4Error : public std::runtime_error {
    int code;
    CustomM4Error(const std::string& msg, int c) : std::runtime_error(msg), code(c) {}
};

static int g_ctor_tag = 0;
__attribute__((constructor))
static void libcpp_m4_init() {
    g_ctor_tag = 0x4200;
}

extern "C" int cpp_dso_ctor_tag() {
    return g_ctor_tag;
}

extern "C" int cpp_dso_compute_and_throw(int x, int should_throw) {
    std::vector<int> vals;
    for (int i = 1; i <= 5; ++i) vals.push_back(x * i);
    int sum = 0;
    for (int v : vals) sum += v;
    if (should_throw) {
        throw CustomM4Error("m4_cross_dso_boom", sum + g_ctor_tag);
    }
    return sum + g_ctor_tag;
}
