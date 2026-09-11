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

#include <string>

#include <SgxEcdsaAttestation/QuoteVerification.h>
#include <SgxEcdsaAttestation/AttestationParsers.h>
#include <TcbInfoGenerator.h>

using namespace ::intel::sgx::dcap;

namespace
{

std::string tdxModuleIdentitiesForVersionOne()
{
    return R"json(
        "tdxModuleIdentities": [
            {
                "id": "TDX_F0",
                "mrsigner": "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F",
                "attributes": "0000000000000000",
                "attributesMask": "FFFFFFFFFFFFFFFF",
                "tcbLevels": [
                    {
                        "tcb": { "isvsvn": 1 },
                        "tcbStatus": "UpToDate",
                        "tcbDate": "2019-05-23T10:36:02Z",
                        "advisoryIDs": ["INTEL-SA-00079", "INTEL-SA-00076"]
                    }
                ]
            }
        ],
    )json";
}

TEST(TdxEvaluateTcb, ReturnsOkForMatchingTdxTcbInfo)
{
    const auto tcbLevel = TcbInfoGenerator::generateTcbLevelV3(
        validTcbLevelV3Template,
        validTdxTcbV3,
        R"("tcbStatus": "UpToDate")",
        R"("tcbDate": "2019-05-23T10:36:02Z")",
        R"("advisoryIDs": ["INTEL-SA-00079", "INTEL-SA-00076"])");
    const auto tcbInfo = TcbInfoGenerator::generateTdxTcbInfo(validTdxTcbInfoV3Template,
                                                              tcbLevel,
                                                              tdxModuleIdentitiesForVersionOne(),
                                                              validSignatureTemplate);
    uint8_t tcbComponents[TCB_SVNS_SIZE] = {};
    uint8_t teeTcbSvns[TCB_SVNS_SIZE] = {};
    std::copy(DEFAULT_CPUSVN.begin(), DEFAULT_CPUSVN.end(), tcbComponents);
    std::copy(DEFAULT_CPUSVN.begin(), DEFAULT_CPUSVN.end(), teeTcbSvns);
    teeTcbSvns[0] = 1; // TDX module minor SVN
    teeTcbSvns[1] = 0xF0; // TDX module major version -> maps to TDX_F0

    Status tcbStatus = STATUS_TCB_NOT_SUPPORTED;
    std::time_t tcbDate = 0;
    char advisoryIds[MAX_SA_LIST_SIZE] = {};

    const auto result = ::tdxEvaluateTCB(tcbComponents,
                                         static_cast<uint32_t>(DEFAULT_PCESVN),
                                         0,
                                         teeTcbSvns,
                                         tcbInfo.c_str(),
                                         nullptr,
                                         &tcbStatus,
                                         &tcbDate,
                                         advisoryIds);

    EXPECT_EQ(STATUS_OK, result);
    EXPECT_EQ(STATUS_OK, tcbStatus);
    EXPECT_GT(tcbDate, 0);
    EXPECT_STREQ("INTEL-SA-00079,INTEL-SA-00076", advisoryIds);
}

TEST(TdxEvaluateTcb, ReturnsInvalidParameterWhenRequiredInputIsMissing)
{
    uint8_t tcbComponents[TCB_SVNS_SIZE] = {};
    uint8_t teeTcbSvns[TCB_SVNS_SIZE] = {};

    Status tcbStatus = STATUS_OK;
    std::time_t tcbDate = 0;
    char advisoryIds[MAX_SA_LIST_SIZE] = {};

    const auto result = ::tdxEvaluateTCB(tcbComponents,
                                         0,
                                         0,
                                         teeTcbSvns,
                                         nullptr,
                                         nullptr,
                                         &tcbStatus,
                                         &tcbDate,
                                         advisoryIds);

    EXPECT_EQ(STATUS_INVALID_PARAMETER, result);
}

} // namespace
