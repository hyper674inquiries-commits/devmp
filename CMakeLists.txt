cmake_minimum_required(VERSION 3.20)
project(vmp_devirt CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ---- options ----
option(WITH_TRITON "Build the Triton symbolic lifter (devirt command)" ON)

# ---- dependencies ----
# Recommended: vcpkg. Example configure line (Windows, x64):
#   cmake -B build -S . -DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%/scripts/buildsystems/vcpkg.cmake ^
#         -DVCPKG_TARGET_TRIPLET=x64-windows
#   vcpkg install unicorn capstone triton llvm
find_path(UNICORN_INCLUDE unicorn/unicorn.h)
find_library(UNICORN_LIB NAMES unicorn)
find_path(CAPSTONE_INCLUDE capstone/capstone.h)
find_library(CAPSTONE_LIB NAMES capstone)

add_executable(vmp_devirt
    src/main.cpp
    src/engine.cpp
    src/snapshot_win.cpp)

target_include_directories(vmp_devirt PRIVATE include ${UNICORN_INCLUDE} ${CAPSTONE_INCLUDE})
target_link_libraries(vmp_devirt PRIVATE ${UNICORN_LIB} ${CAPSTONE_LIB})

if (WITH_TRITON)
    find_package(triton CONFIG QUIET)
    target_sources(vmp_devirt PRIVATE src/lifter_triton.cpp)
    if (triton_FOUND)
        target_link_libraries(vmp_devirt PRIVATE triton::triton)
    else()
        # fallback: link by name if vcpkg exported plain lib
        find_library(TRITON_LIB NAMES triton libtriton)
        find_path(TRITON_INCLUDE triton/context.hpp)
        target_include_directories(vmp_devirt PRIVATE ${TRITON_INCLUDE})
        target_link_libraries(vmp_devirt PRIVATE ${TRITON_LIB})
    endif()
else()
    target_compile_definitions(vmp_devirt PRIVATE NO_TRITON=1)
endif()

if (WIN32)
    target_link_libraries(vmp_devirt PRIVATE psapi)
endif()
