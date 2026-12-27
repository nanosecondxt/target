#pragma once
#include <stdint.h>
#ifdef CENTERRA_RUNTIME_BUILD
#define CPX_API __declspec(dllexport)
#else
#define CPX_API __declspec(dllimport)
#endif
#ifdef __cplusplus
extern "C" {
#endif
// All buffers are borrowed for this call. Output is written only on success.
CPX_API int centerra_run_v1(const uint8_t *package, uint32_t size, const uint8_t *public_key,
                            uint32_t key_size, uint32_t argument, uint32_t steps, uint32_t *result);
#ifdef __cplusplus
}
#endif
