# Copyright (c) 2017, Intel Corporation
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
#    * Redistributions of source code must retain the above copyright notice,
#      this list of conditions and the following disclaimer.
#    * Redistributions in binary form must reproduce the above copyright
#      notice, this list of conditions and the following disclaimer in the
#      documentation and/or other materials provided with the distribution.
#    * Neither the name of Intel Corporation nor the names of its contributors
#      may be used to endorse or promote products derived from this software
#      without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
# AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
# CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
# OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
# OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

cmake_minimum_required(VERSION 3.12)
project(ThirdParty)

include(ExternalProject)

hunter_add_package(OpenSSL)
hunter_add_package(GTest)

add_library(rapidjson INTERFACE)
file(GLOB RAPIDJSON_SOURCE_FILES ${CMAKE_CURRENT_SOURCE_DIR}/rapidjson/include/rapidjson/*.h)
target_sources(rapidjson INTERFACE ${RAPIDJSON_SOURCE_FILES})
target_include_directories(rapidjson SYSTEM INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/rapidjson/include/")

add_library(argtable3 STATIC ${CMAKE_CURRENT_SOURCE_DIR}/argtable3/argtable3.c)
target_include_directories(argtable3 SYSTEM PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/argtable3/)

# Disable warnings for external library
set_target_properties(argtable3 PROPERTIES COMPILE_FLAGS "-w")

if(BUILD_QVL_TOKEN)
    # jwt-cpp is a submodule, consumed pristine. The SGX_JWT patch strips its use
    # of std::get_time and gmtime, which tlibc does not provide; it is applied to a
    # build-tree copy so the submodule worktree is never dirtied.
    set(JWT_CPP_SOURCE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/jwt-cpp")

    if(NOT EXISTS "${JWT_CPP_SOURCE_DIR}/include/jwt-cpp/jwt.h")
        message(FATAL_ERROR
            "BUILD_QVL_TOKEN requires the jwt-cpp submodule. Run:\n"
            "  git submodule update --init Src/ThirdParty/jwt-cpp")
    endif()
    set(JWT_CPP_PATCHED_DIR "${CMAKE_CURRENT_BINARY_DIR}/jwt-cpp-patched")

    find_program(PATCH_EXECUTABLE NAMES patch)
    if(NOT PATCH_EXECUTABLE)
        message(FATAL_ERROR "BUILD_QVL_TOKEN requires the 'patch' utility to apply the SGX_JWT patch to jwt-cpp")
    endif()

    file(REMOVE_RECURSE "${JWT_CPP_PATCHED_DIR}")
    file(COPY "${JWT_CPP_SOURCE_DIR}/include" DESTINATION "${JWT_CPP_PATCHED_DIR}")
    execute_process(
            COMMAND "${PATCH_EXECUTABLE}" -p1 -i "${CMAKE_CURRENT_SOURCE_DIR}/jwt-cpp-sgx.patch"
            WORKING_DIRECTORY "${JWT_CPP_PATCHED_DIR}"
            RESULT_VARIABLE JWT_CPP_PATCH_RESULT
            OUTPUT_VARIABLE JWT_CPP_PATCH_OUTPUT
            ERROR_VARIABLE JWT_CPP_PATCH_OUTPUT)
    if(NOT JWT_CPP_PATCH_RESULT EQUAL 0)
        message(FATAL_ERROR "Failed to apply the SGX_JWT patch to jwt-cpp:\n${JWT_CPP_PATCH_OUTPUT}")
    endif()

    add_library(jwt-cpp INTERFACE)
    target_include_directories(jwt-cpp SYSTEM INTERFACE "${JWT_CPP_PATCHED_DIR}/include")
    target_compile_definitions(jwt-cpp INTERFACE SGX_JWT PICOJSON_USE_LOCALE=0)
endif()
