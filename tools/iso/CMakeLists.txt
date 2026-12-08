# Builds sqisign_bench against one SQIsign reference build and a libsecp256k1 install prefix.
#   cmake -S tools/iso -B <dir> -DSQISIGN_SRC=<the-sqisign> -DSQISIGN_BUILD_TYPE=<ref|arm64|broadwell>
#         -DSECP_PREFIX=<prefix> -DISO_IMPL=<label> -DCMAKE_BUILD_TYPE=Release
# Driven by scripts/build_iso.sh.
cmake_minimum_required(VERSION 3.13)
project(iso_bench C)

set(SQISIGN_SRC "" CACHE PATH "the-sqisign checkout")
set(SECP_PREFIX "" CACHE PATH "libsecp256k1 install prefix (include/, lib/libsecp256k1.a)")
set(ISO_IMPL "unknown" CACHE STRING "label printed by the bench")
if(NOT SQISIGN_SRC OR NOT SECP_PREFIX)
  message(FATAL_ERROR "set SQISIGN_SRC and SECP_PREFIX")
endif()

# Only level I (p324_3) is needed; signing is needed to make the signatures the bench verifies.
set(ENABLE_SIGN ON CACHE BOOL "" FORCE)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
add_subdirectory(${SQISIGN_SRC} sqisign EXCLUDE_FROM_ALL)

add_executable(sqisign_bench sqisign_bench.c)
set_property(TARGET sqisign_bench PROPERTY C_STANDARD 11)
# SQIsign sets these with add_compile_definitions in its own directory, which does not reach this one.
string(TOUPPER "${SQISIGN_BUILD_TYPE}" SQISIGN_BUILD_TYPE_UPPER)
target_compile_definitions(sqisign_bench PRIVATE ISO_IMPL="${ISO_IMPL}" SQISIGN_VARIANT=p324_3 ENABLE_SIGN
                           SQISIGN_BUILD_TYPE_${SQISIGN_BUILD_TYPE_UPPER})
target_include_directories(sqisign_bench PRIVATE ${SQISIGN_SRC}/src/nistapi/p324_3 ${SQISIGN_SRC}/include
                           ${SECP_PREFIX}/include)
target_link_libraries(sqisign_bench PRIVATE sqisign_p324_3_nistapi ${SECP_PREFIX}/lib/libsecp256k1.a)
