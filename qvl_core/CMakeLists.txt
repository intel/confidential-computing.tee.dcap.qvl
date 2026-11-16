#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

cmake_minimum_required(VERSION 3.12)

project(QvlCore CXX)

hunter_add_package(OpenSSL)
find_package(OpenSSL REQUIRED)

# The untrusted flavour needs only the attestation type headers, which libsgx-headers ships too.
unset(SGX_HEADERS_INCLUDE CACHE)
find_path(SGX_HEADERS_INCLUDE sgx_qve_header.h HINTS ${SGX_SDK}/include)
if(NOT SGX_HEADERS_INCLUDE)
    message(FATAL_ERROR "QvlCore needs the SGX headers: install libsgx-headers, or set -DSGX_SDK=<path>.")
endif()

if(NOT QVL_CORE_OUT_DIR)
    set(QVL_CORE_OUT_DIR ${CMAKE_CURRENT_SOURCE_DIR}/Build/${CMAKE_BUILD_TYPE})
endif()

file(GLOB SOURCE_FILES
        ${CMAKE_CURRENT_SOURCE_DIR}/*.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/*.h
)
# Service TD only: built into QvlCoreStaticServtdAttest, which is used instead of QvlCore.
set(SERVTD_SOURCE_FILES ${CMAKE_CURRENT_SOURCE_DIR}/qvl_core_servtd.cpp)
list(REMOVE_ITEM SOURCE_FILES ${SERVTD_SOURCE_FILES})

add_library(${PROJECT_NAME} SHARED ${SOURCE_FILES})
add_library(${PROJECT_NAME}Static STATIC ${SOURCE_FILES})

set(QVL_CORE_API_INCLUDE ${PROJECT_SOURCE_DIR}/include CACHE INTERNAL "${PROJECT_NAME} API")

# Public: QvlCore's include/ and the engine API header qvl_core.h includes.
set(QVL_CORE_PUBLIC_INCLUDES
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${ATTESTATION_LIBRARY_API_INCLUDE}
)
# AttestationLibrary's Quote/CertificateChain/CrlStore headers live under src, not
# include, so its source directory has to be on the path as well.
set(QVL_CORE_INCLUDES
        ${QVL_CORE_PUBLIC_INCLUDES}
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${ATTESTATION_COMMONS_API_INCLUDE}
        ${ATTESTATION_PARSERS_API_INCLUDE}
        ${CMAKE_CURRENT_SOURCE_DIR}/../Src/AttestationLibrary/src
)

foreach(_target ${PROJECT_NAME} ${PROJECT_NAME}Static)
    target_include_directories(${_target} PUBLIC ${QVL_CORE_PUBLIC_INCLUDES} PRIVATE ${QVL_CORE_INCLUDES})
    target_include_directories(${_target} SYSTEM PUBLIC ${SGX_HEADERS_INCLUDE})
    target_link_libraries(${_target} PUBLIC
            AttestationCommonsStatic
            AttestationParsersStatic
            AttestationLibraryStatic
            rapidjson
            OpenSSL::SSL
            OpenSSL::Crypto
            )
endforeach()

install(TARGETS ${PROJECT_NAME} DESTINATION lib)
install(TARGETS ${PROJECT_NAME}Static DESTINATION lib)
install(FILES include/qvl_core.h include/qvl_common_defs.h include/qvl_core_servtd.h include/qvl_intel_root_pub_key.h
        DESTINATION include)

set_target_properties(${PROJECT_NAME} PROPERTIES OUTPUT_NAME "QvlCore")
set_target_properties(${PROJECT_NAME}Static PROPERTIES OUTPUT_NAME "QvlCoreStatic")
set_target_properties(${PROJECT_NAME} ${PROJECT_NAME}Static PROPERTIES
        LIBRARY_OUTPUT_DIRECTORY ${QVL_CORE_OUT_DIR}/untrusted
        ARCHIVE_OUTPUT_DIRECTORY ${QVL_CORE_OUT_DIR}/untrusted
        RUNTIME_OUTPUT_DIRECTORY ${QVL_CORE_OUT_DIR}/untrusted)

if(NOT MSVC)
    set_target_properties(${PROJECT_NAME} PROPERTIES LINK_FLAGS "-Wl,--exclude-libs,ALL")
endif()

# On Windows, the tests build from win/QvlCore_test instead.
if(BUILD_TESTS AND NOT MSVC)
    add_subdirectory(test)
endif()

######### QVL Enclave related settings #################################################################################

if(BUILD_ENCLAVE)

    add_library(${PROJECT_NAME}StaticEnclave STATIC ${SOURCE_FILES})

    target_include_directories(${PROJECT_NAME}StaticEnclave PUBLIC ${QVL_CORE_PUBLIC_INCLUDES} PRIVATE ${QVL_CORE_INCLUDES})

    target_include_directories(${PROJECT_NAME}StaticEnclave SYSTEM PUBLIC
            "${SGX_SDK}/include"
            "${SGX_SDK}/include/tlibc"
            "${SGX_SDK}/include/libcxx"
            "${SGX_SDK}/include/stdc++"
            "${SGX_OPENSSL}/include"
            )

    target_link_libraries(${PROJECT_NAME}StaticEnclave PUBLIC
            AttestationCommonsStaticEnclave
            AttestationParsersStaticEnclave
            rapidjson
            )

    target_compile_definitions(${PROJECT_NAME}StaticEnclave PUBLIC SGX_TRUSTED=true)

    set_target_properties(${PROJECT_NAME}StaticEnclave PROPERTIES
            ARCHIVE_OUTPUT_DIRECTORY ${QVL_CORE_OUT_DIR}/trusted)

    target_compile_options(${PROJECT_NAME}StaticEnclave PRIVATE
            $<$<COMPILE_LANGUAGE:CXX>:-nostdinc++>
            $<$<COMPILE_LANGUAGE:C>:-nostdinc>
            )

    install(TARGETS ${PROJECT_NAME}StaticEnclave DESTINATION lib)

    # Service TD (servtd_attest) flavour: QvlCore plus the Service TD rendering.
    add_library(${PROJECT_NAME}StaticServtdAttest STATIC ${SOURCE_FILES} ${SERVTD_SOURCE_FILES})

    target_include_directories(${PROJECT_NAME}StaticServtdAttest PUBLIC ${QVL_CORE_PUBLIC_INCLUDES} PRIVATE ${QVL_CORE_INCLUDES})

    target_include_directories(${PROJECT_NAME}StaticServtdAttest SYSTEM PUBLIC
            "${SGX_SDK}/include"
            "${SGX_SDK}/include/tlibc"
            "${SGX_SDK}/include/libcxx"
            "${SGX_SDK}/include/stdc++"
            "${SGX_OPENSSL}/include"
            )

    target_link_libraries(${PROJECT_NAME}StaticServtdAttest PUBLIC
            AttestationCommonsStaticEnclave
            AttestationParsersStaticEnclave
            rapidjson
            )

    target_compile_definitions(${PROJECT_NAME}StaticServtdAttest PUBLIC SGX_TRUSTED=true SERVTD_ATTEST)

    set_target_properties(${PROJECT_NAME}StaticServtdAttest PROPERTIES
            ARCHIVE_OUTPUT_DIRECTORY ${QVL_CORE_OUT_DIR}/trusted)

    target_compile_options(${PROJECT_NAME}StaticServtdAttest PRIVATE
            $<$<COMPILE_LANGUAGE:CXX>:-nostdinc++>
            $<$<COMPILE_LANGUAGE:C>:-nostdinc>
            )

    install(TARGETS ${PROJECT_NAME}StaticServtdAttest DESTINATION lib)

endif()

########################################################################################################################
