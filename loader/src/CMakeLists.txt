cmake_minimum_required(VERSION 3.22.1)
project("loader")

set(CMAKE_CXX_STANDARD 23)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_definitions(-DZKSU_VERSION=\"${ZKSU_VERSION}\")

aux_source_directory(common COMMON_SRC_LIST)
add_library(common STATIC ${COMMON_SRC_LIST})
target_include_directories(common PRIVATE include)
target_link_libraries(common log)

aux_source_directory(injector INJECTOR_SRC_LIST)
add_library(zygisk SHARED ${INJECTOR_SRC_LIST})
target_compile_options(zygisk PRIVATE -Wno-invalid-offsetof -Wno-unused-private-field)
target_include_directories(zygisk PRIVATE include)
target_link_libraries(zygisk log common lsplt_static)

file(GLOB PTRACER_SRC_LIST CONFIGURE_DEPENDS ptracer/*.cpp)
add_executable(libzygisk_ptrace.so ${PTRACER_SRC_LIST})
target_include_directories(libzygisk_ptrace.so PRIVATE include)
target_link_libraries(libzygisk_ptrace.so log common)
# Keep both hash formats for compatibility with Android 17's linker.
target_link_options(libzygisk_ptrace.so PRIVATE "-Wl,--hash-style=both")

# Android 15+ devices may use 16 KiB base pages. Align every 64-bit ELF
# segment to that boundary; otherwise an RX/RW segment transition can share a
# kernel page and turn valid text into non-executable memory at runtime.
if(CMAKE_SIZEOF_VOID_P EQUAL 8)
    set(NEO_16K_LINK_OPTIONS "-Wl,-z,max-page-size=16384")
    target_link_options(zygisk PRIVATE ${NEO_16K_LINK_OPTIONS})
    target_link_options(libzygisk_ptrace.so PRIVATE ${NEO_16K_LINK_OPTIONS})
endif()

add_library(init_agent SHARED init_agent/agent.cpp init_agent/helper.cpp)
target_include_directories(init_agent PRIVATE include)
target_link_libraries(init_agent PRIVATE log)
target_compile_options(init_agent PRIVATE -fvisibility=hidden -fno-exceptions -fno-rtti)
target_link_options(init_agent PRIVATE ${NEO_16K_LINK_OPTIONS})
if(ANDROID_ABI STREQUAL "arm64-v8a")
    target_compile_options(init_agent PRIVATE -mbranch-protection=standard)
endif()

add_subdirectory(external)
