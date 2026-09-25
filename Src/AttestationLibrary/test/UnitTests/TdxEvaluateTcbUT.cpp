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
#include <IdentityGenerator.h>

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

// Full `"signature": "<hex>"` member; not to be confused with test::validSignatureTemplate, which is the bare hex.
const std::string& tcbInfoSignatureField = ::intel::sgx::dcap::validSignatureTemplate;

std::string upToDateTdxTcbLevel()
{
    return TcbInfoGenerator::generateTcbLevelV3(
        validTcbLevelV3Template,
        validTdxTcbV3,
        R"("tcbStatus": "UpToDate")",
        R"("tcbDate": "2019-05-23T10:36:02Z")",
        R"("advisoryIDs": ["INTEL-SA-00079", "INTEL-SA-00076"])");
}

std::string upToDateTdxTcbInfo()
{
    return TcbInfoGenerator::generateTdxTcbInfo(validTdxTcbInfoV3Template,
                                                upToDateTdxTcbLevel(),
                                                tdxModuleIdentitiesForVersionOne(),
                                                tcbInfoSignatureField);
}

// Body of the "tcbInfo" object. Both optional fields must either be empty or end with a comma.
std::string tdxTcbInfoBody(const std::string& versionField = R"("version": 3,)",
                           const std::string& tcbLevelsField = R"("tcbLevels": [)" + upToDateTdxTcbLevel() + "],")
{
    return R"json({
        )json" + versionField + R"json(
        "id": "TDX",
        "issueDate": "2017-10-04T11:10:45Z",
        "nextUpdate": "2018-06-21T12:36:02Z",
        "fmspc": "0192837465AF",
        "pceId": "0000",
        "tcbType": 0,
        "tdxModule": {
            "mrsigner": "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F",
            "attributes": "0000000000000000",
            "attributesMask": "FFFFFFFFFFFFFFFF"
        },
        )json" + tdxModuleIdentitiesForVersionOne() + tcbLevelsField + R"json(
        "tcbEvaluationDataNumber": 1
    })json";
}

std::string tcbInfoJson(const std::string& tcbInfoField, const std::string& signatureField = tcbInfoSignatureField)
{
    if (tcbInfoField.empty())
    {
        return "{" + signatureField + "}";
    }
    if (signatureField.empty())
    {
        return "{" + tcbInfoField + "}";
    }
    return "{" + tcbInfoField + "," + signatureField + "}";
}

std::string tcbInfoJsonWithBody(const std::string& tcbInfoBody)
{
    return tcbInfoJson(R"("tcbInfo": )" + tcbInfoBody);
}

std::string qeIdentityBody(const std::string& tcbLevels,
                           const std::string& id = R"("TD_QE")",
                           const std::string& version = "2")
{
    return R"json({
        "id": )json" + id + R"json(,
        "version": )json" + version + R"json(,
        "issueDate": "2018-10-04T11:10:45Z",
        "nextUpdate": "2119-06-21T12:36:02Z",
        "tcbEvaluationDataNumber": 1,
        "miscselect": "00000000",
        "miscselectMask": "FFFFFFFF",
        "attributes": "00000000000000000000000000000000",
        "attributesMask": "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF",
        "mrsigner": "0000000000000000000000000000000000000000000000000000000000000000",
        "isvprodid": 2,
        "tcbLevels": )json" + tcbLevels + "}";
}

std::string qeIdentityWithTcbLevels(const std::string& tcbLevels)
{
    return test::enclaveIdentityJsonWithSignature(qeIdentityBody(tcbLevels));
}

const std::string qeTcbLevels = R"json([
    {
        "tcb": { "isvsvn": 6 },
        "tcbDate": "2020-06-23T10:41:29Z",
        "tcbStatus": "UpToDate",
        "advisoryIDs": []
    },
    {
        "tcb": { "isvsvn": 5 },
        "tcbDate": "2019-01-23T10:41:29Z",
        "tcbStatus": "Revoked",
        "advisoryIDs": ["INTEL-SA-00100"]
    }
])json";

struct TdxEvaluateTcbCall
{
    uint8_t tcbComponents[TCB_SVNS_SIZE] = {};
    uint8_t teeTcbSvns[TCB_SVNS_SIZE] = {};
    Status tcbStatus = STATUS_TCB_NOT_SUPPORTED;
    std::time_t tcbDate = 0;
    char advisoryIds[MAX_SA_LIST_SIZE] = {};

    TdxEvaluateTcbCall()
    {
        std::copy(DEFAULT_CPUSVN.begin(), DEFAULT_CPUSVN.end(), tcbComponents);
        std::copy(DEFAULT_CPUSVN.begin(), DEFAULT_CPUSVN.end(), teeTcbSvns);
        teeTcbSvns[0] = 1; // TDX module minor SVN
        teeTcbSvns[1] = 0xF0; // TDX module major version -> maps to TDX_F0
    }

    Status run(const std::string& tcbInfo, const char* qeIdentity, uint16_t qeSvn)
    {
        return ::tdxEvaluateTCB(tcbComponents,
                                static_cast<uint32_t>(DEFAULT_PCESVN),
                                qeSvn,
                                teeTcbSvns,
                                tcbInfo.c_str(),
                                qeIdentity,
                                &tcbStatus,
                                &tcbDate,
                                advisoryIds);
    }
};

// A rejected collateral must leave every output parameter exactly as the caller initialized it.
void expectOutputsUntouched(const TdxEvaluateTcbCall& call)
{
    EXPECT_EQ(STATUS_TCB_NOT_SUPPORTED, call.tcbStatus);
    EXPECT_EQ(0, call.tcbDate);
    EXPECT_STREQ("", call.advisoryIds);
}

TEST(TdxEvaluateTcb, ReturnsOkForMatchingTdxTcbInfo)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), nullptr, 0);

    EXPECT_EQ(STATUS_OK, result);
    EXPECT_EQ(STATUS_OK, call.tcbStatus);
    EXPECT_GT(call.tcbDate, 0);
    EXPECT_STREQ("INTEL-SA-00079,INTEL-SA-00076", call.advisoryIds);
}

TEST(TdxEvaluateTcb, AppliesQeIdentityTcbLevelMatchingQeSvn)
{
    const auto qeIdentity = qeIdentityWithTcbLevels(qeTcbLevels);
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), qeIdentity.c_str(), 5);

    EXPECT_EQ(STATUS_OK, result);
    EXPECT_EQ(STATUS_TCB_REVOKED, call.tcbStatus);
    EXPECT_STREQ("INTEL-SA-00079,INTEL-SA-00076,INTEL-SA-00100", call.advisoryIds);
}

TEST(TdxEvaluateTcb, UpToDateQeIdentityTcbLevelDoesNotChangeResult)
{
    const auto qeIdentity = qeIdentityWithTcbLevels(qeTcbLevels);
    TdxEvaluateTcbCall withQeIdentity;
    TdxEvaluateTcbCall withoutQeIdentity;

    EXPECT_EQ(STATUS_OK, withQeIdentity.run(upToDateTdxTcbInfo(), qeIdentity.c_str(), 7));
    EXPECT_EQ(STATUS_OK, withoutQeIdentity.run(upToDateTdxTcbInfo(), nullptr, 7));

    EXPECT_EQ(withoutQeIdentity.tcbStatus, withQeIdentity.tcbStatus);
    EXPECT_EQ(withoutQeIdentity.tcbDate, withQeIdentity.tcbDate);
    EXPECT_STREQ(withoutQeIdentity.advisoryIds, withQeIdentity.advisoryIds);
}

TEST(TdxEvaluateTcb, ReturnsTcbNotSupportedWhenQeSvnIsBelowEveryQeIdentityTcbLevel)
{
    const auto qeIdentity = qeIdentityWithTcbLevels(qeTcbLevels);
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), qeIdentity.c_str(), 4);

    EXPECT_EQ(STATUS_TCB_NOT_SUPPORTED, result);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenQeIdentityTcbLevelsAreNotAnArray)
{
    const auto qeIdentity = qeIdentityWithTcbLevels(R"("not-an-array")");
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), qeIdentity.c_str(), 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenQeIdentityIsNotJson)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), "not a json", 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenTdIdentityIsPassedAsQeIdentity)
{
    const auto tdIdentity = R"json({"tdIdentity": {
        "id": "QTD",
        "version": 1,
        "issueDate": "2018-10-04T11:10:45Z",
        "nextUpdate": "2119-06-21T12:36:02Z",
        "tcbEvaluationDataNumber": 1,
        "xfam": "0000000000000000",
        "xfamMask": "FFFFFFFFFFFFFFFF",
        "attributes": "0000000000000000",
        "attributesMask": "FFFFFFFFFFFFFFFF",
        "mrsigner": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "mrConfigId": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "mrOwner": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "mrOwnerConfigId": "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "isvprodid": "00000000000000000000000000000000",
        "tcbLevels": )json" + qeTcbLevels + R"json(}, "signature": ")json" + test::validSignatureTemplate + R"json("})json";
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), tdIdentity.c_str(), 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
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

    EXPECT_EQ(STATUS_INVALID_PARAM, result);
}

// Malformed TCB Info

TEST(TdxEvaluateTcb, AcceptsTcbInfoBuiltFromBodyHelperUsedByMalformedTcbInfoTests)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run(tcbInfoJsonWithBody(tdxTcbInfoBody()), nullptr, 0);

    EXPECT_EQ(STATUS_OK, result);
    EXPECT_EQ(STATUS_OK, call.tcbStatus);
    EXPECT_STREQ("INTEL-SA-00079,INTEL-SA-00076", call.advisoryIds);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedTcbInfoFormatWhenTcbInfoIsNotJson)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run("malformed tcbInfo", nullptr, 0);

    EXPECT_EQ(STATUS_SGX_TCB_INFO_UNSUPPORTED_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedTcbInfoFormatWhenTcbInfoIsEmpty)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run("", nullptr, 0);

    EXPECT_EQ(STATUS_SGX_TCB_INFO_UNSUPPORTED_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedTcbInfoFormatWhenTcbInfoIsTruncated)
{
    const auto tcbInfo = upToDateTdxTcbInfo();
    TdxEvaluateTcbCall call;

    const auto result = call.run(tcbInfo.substr(0, tcbInfo.size() / 2), nullptr, 0);

    EXPECT_EQ(STATUS_SGX_TCB_INFO_UNSUPPORTED_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedTcbInfoFormatWhenTcbInfoIsJsonArray)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run("[" + upToDateTdxTcbInfo() + "]", nullptr, 0);

    EXPECT_EQ(STATUS_SGX_TCB_INFO_UNSUPPORTED_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedTcbInfoFormatWhenTcbInfoFieldIsMissing)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run(tcbInfoJson(""), nullptr, 0);

    EXPECT_EQ(STATUS_SGX_TCB_INFO_UNSUPPORTED_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedTcbInfoFormatWhenTcbInfoFieldIsNotAnObject)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run(tcbInfoJsonWithBody(R"("not-an-object")"), nullptr, 0);

    EXPECT_EQ(STATUS_SGX_TCB_INFO_UNSUPPORTED_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedTcbInfoFormatWhenTcbInfoVersionIsMissing)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run(tcbInfoJsonWithBody(tdxTcbInfoBody("")), nullptr, 0);

    EXPECT_EQ(STATUS_SGX_TCB_INFO_UNSUPPORTED_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsTcbInfoInvalidWhenTcbInfoSignatureIsMissing)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run(tcbInfoJson(R"("tcbInfo": )" + tdxTcbInfoBody(), ""), nullptr, 0);

    EXPECT_EQ(STATUS_SGX_TCB_INFO_INVALID, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsTcbInfoInvalidWhenTcbInfoSignatureIsNotHex)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run(tcbInfoJson(R"("tcbInfo": )" + tdxTcbInfoBody(), R"("signature": "not-hex")"), nullptr, 0);

    EXPECT_EQ(STATUS_SGX_TCB_INFO_INVALID, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsTcbInfoInvalidWhenTcbInfoVersionIsUnsupported)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run(tcbInfoJsonWithBody(tdxTcbInfoBody(R"("version": 99,)")), nullptr, 0);

    EXPECT_EQ(STATUS_SGX_TCB_INFO_INVALID, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsTcbInfoInvalidWhenTcbInfoVersionIsNotAnInteger)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run(tcbInfoJsonWithBody(tdxTcbInfoBody(R"("version": "3",)")), nullptr, 0);

    EXPECT_EQ(STATUS_SGX_TCB_INFO_INVALID, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsTcbInfoInvalidWhenTcbInfoTcbLevelsAreMissing)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run(tcbInfoJsonWithBody(tdxTcbInfoBody(R"("version": 3,)", "")), nullptr, 0);

    EXPECT_EQ(STATUS_SGX_TCB_INFO_INVALID, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsTcbInfoInvalidWhenTcbInfoTcbLevelsAreNotAnArray)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run(tcbInfoJsonWithBody(tdxTcbInfoBody(R"("version": 3,)", R"("tcbLevels": "not-an-array",)")), nullptr, 0);

    EXPECT_EQ(STATUS_SGX_TCB_INFO_INVALID, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsTcbInfoInvalidWhenTcbInfoTcbLevelsAreEmpty)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run(tcbInfoJsonWithBody(tdxTcbInfoBody(R"("version": 3,)", R"("tcbLevels": [],)")), nullptr, 0);

    EXPECT_EQ(STATUS_SGX_TCB_INFO_INVALID, result);
    expectOutputsUntouched(call);
}

// Malformed QE Identity

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenQeIdentityIsEmpty)
{
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), "", 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenQeIdentityIsTruncated)
{
    const auto qeIdentity = qeIdentityWithTcbLevels(qeTcbLevels);
    const auto truncated = qeIdentity.substr(0, qeIdentity.size() / 2);
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), truncated.c_str(), 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenQeIdentityIsJsonArray)
{
    const auto qeIdentity = "[" + qeIdentityWithTcbLevels(qeTcbLevels) + "]";
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), qeIdentity.c_str(), 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenEnclaveIdentityFieldIsMissing)
{
    const auto qeIdentity = R"({"signature": ")" + test::validSignatureTemplate + R"("})";
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), qeIdentity.c_str(), 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenEnclaveIdentityFieldIsNotAnObject)
{
    const auto qeIdentity = test::enclaveIdentityJsonWithSignature(R"("not-an-object")");
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), qeIdentity.c_str(), 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenQeIdentitySignatureIsMissing)
{
    const auto qeIdentity = R"({"enclaveIdentity": )" + qeIdentityBody(qeTcbLevels) + "}";
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), qeIdentity.c_str(), 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenQeIdentityVersionIsUnsupported)
{
    const auto qeIdentity = test::enclaveIdentityJsonWithSignature(qeIdentityBody(qeTcbLevels, R"("TD_QE")", "99"));
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), qeIdentity.c_str(), 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenQeIdentityIdIsUnknown)
{
    const auto qeIdentity = test::enclaveIdentityJsonWithSignature(qeIdentityBody(qeTcbLevels, R"("UNKNOWN_ENCLAVE")"));
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), qeIdentity.c_str(), 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenQeIdentityTcbLevelsAreEmpty)
{
    const auto qeIdentity = qeIdentityWithTcbLevels("[]");
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), qeIdentity.c_str(), 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenQeIdentityTcbLevelIsNotAnObject)
{
    const auto qeIdentity = qeIdentityWithTcbLevels(R"(["not-an-object"])");
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), qeIdentity.c_str(), 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenQeIdentityTcbLevelHasNoIsvsvn)
{
    const auto qeIdentity = qeIdentityWithTcbLevels(R"json([
        {
            "tcb": {},
            "tcbDate": "2020-06-23T10:41:29Z",
            "tcbStatus": "UpToDate",
            "advisoryIDs": []
        }
    ])json");
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), qeIdentity.c_str(), 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
    expectOutputsUntouched(call);
}

TEST(TdxEvaluateTcb, ReturnsUnsupportedQeIdentityFormatWhenQeIdentityTcbLevelHasUnknownTcbStatus)
{
    const auto qeIdentity = qeIdentityWithTcbLevels(R"json([
        {
            "tcb": { "isvsvn": 5 },
            "tcbDate": "2020-06-23T10:41:29Z",
            "tcbStatus": "NotAStatus",
            "advisoryIDs": []
        }
    ])json");
    TdxEvaluateTcbCall call;

    const auto result = call.run(upToDateTdxTcbInfo(), qeIdentity.c_str(), 5);

    EXPECT_EQ(STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT, result);
    expectOutputsUntouched(call);
}

} // namespace
