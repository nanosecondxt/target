#include <centerra/runtime.h>
#include <centerra/vm.hpp>
using namespace centerra;
int centerra_run_v1(const uint8_t *data, uint32_t size, const uint8_t *public_key, uint32_t key_size,
                    uint32_t argument, uint32_t steps, uint32_t *result) try {
    require(data && size && size <= limit && public_key && key_size == 72 && result, Code::usage,
            "Invalid input");
    Trust trust;
    trust.enroll({public_key, key_size});
    auto program = vm::Program::open({data, size}, trust);
    *result = program.run(argument, {steps});
    return 0;
} catch (const Error &e) {
    return static_cast<int>(e.code);
} catch (...) {
    return static_cast<int>(Code::internal);
}
