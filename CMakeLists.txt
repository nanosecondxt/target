cmake_minimum_required(VERSION 3.25)
set(CMAKE_MSVC_DEBUG_INFORMATION_FORMAT "$<$<CONFIG:Debug,RelWithDebInfo>:Embedded>")
project(CenterraProtectX VERSION 0.2.0 LANGUAGES CXX)
if(NOT WIN32 OR NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR NOT CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "x64")
  message(FATAL_ERROR "Use Visual Studio x64")
endif()
include(cmake/SecurityFlags.cmake)
include(CTest)
file(SHA256 "${CMAKE_CURRENT_SOURCE_DIR}/third_party/nlohmann/json.hpp" json_digest)
if(NOT json_digest STREQUAL "aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63")
  message(FATAL_ERROR "Unexpected nlohmann/json v3.12.0 header")
endif()
add_library(centerra_sdk STATIC
  core/configuration.cpp
  updates/update.cpp
  licensing/license.cpp
  vm/codec.cpp
  vm/verifier.cpp
  vm/interpreter.cpp
  integrity/manifest.cpp
  vault/vault.cpp
  crypto/providers.cpp
  core/wire.cpp
  crypto/cng.cpp
)
add_library(Centerra::SDK ALIAS centerra_sdk)
set_target_properties(centerra_sdk PROPERTIES EXPORT_NAME SDK)
target_include_directories(centerra_sdk PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/sdk/include>" "$<INSTALL_INTERFACE:include>")
target_include_directories(centerra_sdk SYSTEM PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/third_party>")
target_compile_features(centerra_sdk PUBLIC cxx_std_20)
target_compile_definitions(centerra_sdk PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00)
target_link_libraries(centerra_sdk PRIVATE bcrypt crypt32 ncrypt cabinet wintrust)
centerra_harden(centerra_sdk)
add_executable(centerra apps/main.cpp apps/executable.cpp)
target_compile_definitions(centerra PRIVATE CENTERRA_SDK_VERSION=L"${CMAKE_VS_WINDOWS_TARGET_PLATFORM_VERSION}")
target_link_libraries(centerra PRIVATE Centerra::SDK comdlg32 shell32 ole32)
centerra_harden(centerra)
add_executable(centerra_bench benchmarks/bench.cpp)
target_link_libraries(centerra_bench PRIVATE Centerra::SDK psapi)
centerra_harden(centerra_bench)
add_library(centerra_runtime SHARED sdk/src/runtime.cpp)
target_compile_definitions(centerra_runtime PRIVATE CENTERRA_RUNTIME_BUILD)
target_link_libraries(centerra_runtime PRIVATE Centerra::SDK)
centerra_harden(centerra_runtime)
add_executable(runtime_example examples/runtime.cpp)
target_link_libraries(runtime_example PRIVATE Centerra::SDK centerra_runtime)
centerra_harden(runtime_example)
install(TARGETS centerra centerra_runtime centerra_sdk EXPORT CenterraTargets RUNTIME DESTINATION bin ARCHIVE DESTINATION lib)
install(EXPORT CenterraTargets FILE CenterraConfig.cmake NAMESPACE Centerra:: DESTINATION lib/cmake/Centerra)
install(DIRECTORY sdk/include/ DESTINATION include)
install(DIRECTORY third_party/nlohmann DESTINATION include)
install(FILES LICENSE README.md SECURITY.md THREAT_MODEL.md PROJECT_STATUS.md DESTINATION .)
install(DIRECTORY docs/ DESTINATION docs)
if(BUILD_TESTING)
  add_test(NAME runtime_example COMMAND runtime_example)
  add_subdirectory(tests)
endif()
