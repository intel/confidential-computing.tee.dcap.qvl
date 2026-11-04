#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

cmake_minimum_required(VERSION 3.12)
set(SUBPROJECT_NAME ${PROJECT_NAME}_UT)

hunter_add_package(GTest)
find_package(GTest CONFIG REQUIRED)

enable_testing()

# QvlCore's sources are compiled in rather than QvlCoreStatic linked: the stubs in mock/ replace the engine,
# and --gc-sections drops the entry points that would need the rest of it.
file(GLOB TEST_FILES ${CMAKE_CURRENT_SOURCE_DIR}/*.cpp)
file(GLOB STUB_FILES ${CMAKE_CURRENT_SOURCE_DIR}/mock/*.cpp)
add_executable(${SUBPROJECT_NAME} ${TEST_FILES} ${STUB_FILES} ${SOURCE_FILES})

target_include_directories(${SUBPROJECT_NAME} PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/mock
        ${QVL_CORE_INCLUDES}
)
target_include_directories(${SUBPROJECT_NAME} SYSTEM PRIVATE ${SGX_HEADERS_INCLUDE})
# The stubs keep the engine's signatures but ignore most arguments, and the tests cast out-of-range values to enums
# on purpose; QvlCore's own sources keep every warning.
set_source_files_properties(${STUB_FILES} PROPERTIES COMPILE_OPTIONS -Wno-unused-parameter)
set_source_files_properties(${CMAKE_CURRENT_SOURCE_DIR}/qve_logic_tests.cpp PROPERTIES COMPILE_OPTIONS -Wno-conversion)
# -Og as in the engine's tests: full optimization inlines destructors that need the engine's vtables.
# UBSan's vptr check needs the engine's typeinfo too, so only that check is off.
target_compile_options(${SUBPROJECT_NAME} PRIVATE $<$<CONFIG:Release>:-Og> $<$<CONFIG:Debug>:-fno-sanitize=vptr>)
target_link_options(${SUBPROJECT_NAME} PRIVATE -Wl,--gc-sections)

target_link_libraries(${SUBPROJECT_NAME}
        rapidjson
        OpenSSL::Crypto
        GTest::gmock_main
)

install(TARGETS ${SUBPROJECT_NAME} DESTINATION bin)
add_test(NAME ${SUBPROJECT_NAME} COMMAND $<TARGET_FILE:${SUBPROJECT_NAME}> --gtest_output=xml:${QVL_DIST_DIR}/results/${SUBPROJECT_NAME}Results.xml)
