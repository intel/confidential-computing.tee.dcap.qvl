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

file(GLOB TEST_FILES ${CMAKE_CURRENT_SOURCE_DIR}/*.cpp)
add_executable(${SUBPROJECT_NAME} ${TEST_FILES})

target_link_libraries(${SUBPROJECT_NAME}
        ${PROJECT_NAME}Static
        GTest::gtest_main
)

install(TARGETS ${SUBPROJECT_NAME} DESTINATION bin)
add_test(NAME ${SUBPROJECT_NAME} COMMAND $<TARGET_FILE:${SUBPROJECT_NAME}> --gtest_output=xml:${QVL_DIST_DIR}/results/${SUBPROJECT_NAME}Results.xml)
