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
#include <limits>
#include <OpensslHelpers/Bytes.h>
#include "SgxEcdsaAttestation/QuoteVerification.h"
using namespace testing;
using namespace ::intel::sgx::dcap;

TEST(MapModelToFmspc, ReturnsInvalidParameterWhenModelIsNull)
{
    std::array<char, FMSPC_SIZE> fmspc{};
    const ll_qvl_attestation_env_t environment = LL_QVL_ATT_ENV_LIV;
    EXPECT_EQ(STATUS_INVALID_PARAM, mapModelToFmspc(nullptr, environment, fmspc.data()));
}

TEST(MapModelToFmspc, ReturnsInvalidParameterWhenFmspcIsNull)
{
    const ll_qvl_attestation_env_t environment = LL_QVL_ATT_ENV_LIV;
    EXPECT_EQ(STATUS_INVALID_PARAM, mapModelToFmspc("00C06FX00000", environment, nullptr));
}

TEST(MapModelToFmspc, ReturnsInvalidParameterForUnknownEnvironmentWithoutWritingFmspc)
{
    const std::array<int, 3> invalidEnvironments = {
        static_cast<int>(LL_QVL_ATT_ENV_VAL) + 1,
        std::numeric_limits<int>::max(),
        -1
    };

    for (const int value : invalidEnvironments) {
        SCOPED_TRACE(value);
        std::array<char, FMSPC_SIZE> fmspc;
        fmspc.fill(static_cast<char>(0x5A));
        const auto environment = static_cast<ll_qvl_attestation_env_t>(value);
        EXPECT_EQ(STATUS_INVALID_PARAM, mapModelToFmspc("00A06E040000", environment, fmspc.data()));
        EXPECT_EQ((std::array<char, FMSPC_SIZE>{'Z', 'Z', 'Z', 'Z', 'Z', 'Z'}), fmspc);
    }
}

TEST(MapModelToFmspc, ReturnsMissingParametersForUnknownModel)
{
    std::array<char, FMSPC_SIZE> fmspc{};
    const ll_qvl_attestation_env_t environment = LL_QVL_ATT_ENV_LIV;
    EXPECT_EQ(STATUS_MISSING_PARAMETERS, mapModelToFmspc("FFFFFFFFFFFF", environment, fmspc.data()));
}

TEST(MapModelToFmspc, ReturnsOkAndExpectedBytesForKnownModels)
{
    std::array<char, FMSPC_SIZE> fmspc{};
    ll_qvl_attestation_env_t environment = LL_QVL_ATT_ENV_LIV;
    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00C06FX00000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("B0C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00C06F000000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("B0C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00C06F900000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("B0C06F000000").data(), FMSPC_SIZE));

    // Test with different environments VAL equals to LIV
    environment = LL_QVL_ATT_ENV_VAL;

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00C06FX00000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("B0C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00C06FX10000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("B0C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00C06FX20000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("B0C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00C06FX70000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("B0C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06EX40000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06E050000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06DX00000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D080000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06DX10000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D080000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06DX20000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D080000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06DX30000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D080000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06DX40000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D080000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06DX70000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D080000").data(), FMSPC_SIZE));

    // Test with different environment SBX
    environment = LL_QVL_ATT_ENV_SBX;

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00806FX00000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("10806F070000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00806FX10000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("10806F070000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00806FX20000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("10806F070000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00C06FX00000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00C06F000000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00C06F700000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00C06FF00000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00C06FX10000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00C06FX20000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00C06FX70000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00C06F000000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06EX00000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("10A06E040000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06EX40000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("10A06E040000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06EX70000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("10A06E040000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06DX00000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D070000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06DX10000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D070000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06DX20000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D070000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06DX40000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D070000").data(), FMSPC_SIZE));

    ASSERT_EQ(STATUS_OK, mapModelToFmspc("00A06DX70000", environment, fmspc.data()));
    EXPECT_EQ(0, std::memcmp(fmspc.data(), hexStringToBytes("00A06D070000").data(), FMSPC_SIZE));
}
