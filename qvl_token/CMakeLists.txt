#
# Copyright(c) 2011-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

cmake_minimum_required(VERSION 3.12)

project(QvlToken CXX)

hunter_add_package(OpenSSL)
find_package(OpenSSL REQUIRED)

file(GLOB SOURCE_FILES
        ${CMAKE_CURRENT_SOURCE_DIR}/*.cpp
        ${CMAKE_CURRENT_SOURCE_DIR}/*.h
)

add_library(${PROJECT_NAME} SHARED ${SOURCE_FILES})
add_library(${PROJECT_NAME}Static STATIC ${SOURCE_FILES})

set(QVL_TOKEN_API_INCLUDE ${PROJECT_SOURCE_DIR}/include CACHE INTERNAL "${PROJECT_NAME} API")

# QvlToken builds on QvlCore's internals, which QvlCore keeps private.
foreach(_target ${PROJECT_NAME} ${PROJECT_NAME}Static)
    target_include_directories(${_target} PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
            PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} $<TARGET_PROPERTY:QvlCoreStatic,INCLUDE_DIRECTORIES>)
    target_link_libraries(${_target} PUBLIC
            QvlCoreStatic
            jwt-cpp
            OpenSSL::SSL
            OpenSSL::Crypto
            )
endforeach()

install(TARGETS ${PROJECT_NAME} DESTINATION lib)
install(TARGETS ${PROJECT_NAME}Static DESTINATION lib)
install(FILES include/qvl_token.h DESTINATION include)

set_target_properties(${PROJECT_NAME} PROPERTIES OUTPUT_NAME "QvlToken")
set_target_properties(${PROJECT_NAME}Static PROPERTIES OUTPUT_NAME "QvlTokenStatic")
if(NOT QVL_TOKEN_OUT_DIR)
    set(QVL_TOKEN_OUT_DIR ${CMAKE_CURRENT_SOURCE_DIR}/Build/${CMAKE_BUILD_TYPE})
endif()
set_target_properties(${PROJECT_NAME} ${PROJECT_NAME}Static PROPERTIES
        LIBRARY_OUTPUT_DIRECTORY ${QVL_TOKEN_OUT_DIR}/untrusted
        ARCHIVE_OUTPUT_DIRECTORY ${QVL_TOKEN_OUT_DIR}/untrusted
        RUNTIME_OUTPUT_DIRECTORY ${QVL_TOKEN_OUT_DIR}/untrusted)

if(NOT MSVC)
    set_target_properties(${PROJECT_NAME} PROPERTIES LINK_FLAGS "-Wl,--exclude-libs,ALL")
endif()

if(BUILD_TESTS)
    add_subdirectory(test)
endif()

######### QVL Enclave related settings #################################################################################

if(BUILD_ENCLAVE)

    add_library(${PROJECT_NAME}StaticEnclave STATIC ${SOURCE_FILES})

    target_include_directories(${PROJECT_NAME}StaticEnclave PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
            PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} $<TARGET_PROPERTY:QvlCoreStaticEnclave,INCLUDE_DIRECTORIES>)

    target_include_directories(${PROJECT_NAME}StaticEnclave SYSTEM PUBLIC
            "${SGX_SDK}/include"
            "${SGX_SDK}/include/tlibc"
            "${SGX_SDK}/include/libcxx"
            "${SGX_SDK}/include/stdc++"
            "${SGX_OPENSSL}/include"
            )

    target_link_libraries(${PROJECT_NAME}StaticEnclave PUBLIC
            QvlCoreStaticEnclave
            jwt-cpp
            )

    target_compile_definitions(${PROJECT_NAME}StaticEnclave PUBLIC SGX_TRUSTED=true)

    set_target_properties(${PROJECT_NAME}StaticEnclave PROPERTIES
            ARCHIVE_OUTPUT_DIRECTORY ${QVL_TOKEN_OUT_DIR}/trusted)

    target_compile_options(${PROJECT_NAME}StaticEnclave PRIVATE
            $<$<COMPILE_LANGUAGE:CXX>:-nostdinc++>
            $<$<COMPILE_LANGUAGE:C>:-nostdinc>
            )

    install(TARGETS ${PROJECT_NAME}StaticEnclave DESTINATION lib)

endif()

########################################################################################################################
