/*
* Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *   * Redistributions of source code must retain the above copyright
 *     notice, this list of conditions and the following disclaimer.
 *   * Redistributions in binary form must reproduce the above copyright
 *     notice, this list of conditions and the following disclaimer in
 *     the documentation and/or other materials provided with the
 *     distribution.
 *   * Neither the name of Intel Corporation nor the names of its
 *     contributors may be used to endorse or promote products derived
 *     from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */

#include <gtest/gtest.h>
#include <array>
#include <cstring>
#include <OpensslHelpers/Bytes.h>
#include "SgxEcdsaAttestation/QuoteVerification.h"
using namespace testing;
using namespace ::intel::sgx::dcap;

TEST(MapModelToFmspc, ReturnsInvalidParameterWhenModelIsNull)
{
    std::array<char, FMSPC_SIZE> fmspc{};
    const ll_qvl_attestation_env_t environment = LL_QVL_ATT_ENV_LIV;
    EXPECT_EQ(STATUS_INVALID_PARAM, mapModelToFmspc(nullptr, &environment, fmspc.data()));
}

TEST(MapModelToFmspc, ReturnsInvalidParameterWhenFmspcIsNull)
{
    const ll_qvl_attestation_env_t environment = LL_QVL_ATT_ENV_LIV;
    EXPECT_EQ(STATUS_INVALID_PARAM, mapModelToFmspc("00000000FX060C0000000080", &environment, nullptr));
}

TEST(MapModelToFmspc, ReturnsMissingParametersForUnknownModel)
{
    std::array<char, FMSPC_SIZE> fmspc{};
    const ll_qvl_attestation_env_t environment = LL_QVL_ATT_ENV_LIV;
    EXPECT_EQ(STATUS_MISSING_PARAMETERS, mapModelToFmspc("FFFFFFFFFFFF", &environment, fmspc.data()));
}

TEST(MapModelToFmspc, ReturnsOkAndExpectedBytesForKnownModels)
{
    std::array<char, FMSPC_SIZE> fmspc{};
    ll_qvl_attestation_env_t environment = LL_QVL_ATT_ENV_LIV;
    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000000FX060C0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("B0C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000000F0060C0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("B0C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000000F9060C0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("B0C06F000000").data(), FMSPC_SIZE));

    environment = LL_QVL_ATT_ENV_VAL;

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000000FF060C0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("B0C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000000DX060A0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D080000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000500DX060A0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D080000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000700DX060A0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D080000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000400EX060A0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06E050000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000000FX060C0000000080", NULL, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("B0C06F000000").data(), FMSPC_SIZE));

    environment = LL_QVL_ATT_ENV_SBX;

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000000FX060C0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000000F0060C0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000000F7060C0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000000FF060C0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000000DX060A0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D070000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000500DX060A0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D070000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000700DX060A0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D070000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000000EX060A0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("10A06E040000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000400EX060A0000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("10A06E040000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00000000FX06080000000080", &environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("10806F070000").data(), FMSPC_SIZE));
}
