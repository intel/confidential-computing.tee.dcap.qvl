/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

// The Service TD rendering is static and built only into the Service TD flavour, so it is
// compiled into this test translation unit rather than linked.
#include "../qvl_core_servtd.cpp"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <array>
#include <set>
#include <vector>

#include "MockEnclaveIdentity.h"
#include "MockPckCertificate.h"
#include "MockTcbInfo.h"
#include "mock/TestQuote.h"

using namespace intel::sgx::dcap::parser::json;
using namespace intel::sgx::dcap::parser::x509;
using ::testing::NiceMock;
using ::testing::Return;
using ::testing::ReturnRef;

namespace {

using TdxSvn = std::array<uint8_t, 16>;

// Marker values: each field of the record must come from exactly one of these sources.
constexpr time_t kGenericTcbLevelDate = 1001;
constexpr time_t kGenericPlatformDate = 1002;
constexpr time_t kGenericQeDate = 1003;
constexpr time_t kGenericTcbDateCurrent = 1004;
constexpr uint32_t kGenericTcbEvalNum = 17;
constexpr uint32_t kGenericQeEvalNum = 18;
constexpr uint32_t kTcbInfoEvalNum = 19;
constexpr time_t kLevelDateHigh = 2000;
constexpr time_t kLevelDateLow = 1500;
constexpr uint32_t kQeIsvSvn = 7;

TdxSvn svn(uint8_t first, uint8_t majorVersion, uint8_t rest)
{
    TdxSvn s;
    s.fill(rest);
    s[0] = first;
    s[1] = majorVersion;
    return s;
}

// The record is packed and gtest binds its arguments by reference: compare copies of its fields.
template <typename T>
T value(T field)
{
    return field;
}

std::vector<TcbComponent> components(const TdxSvn& s)
{
    return std::vector<TcbComponent>(s.begin(), s.end());
}

class ServtdRecordTest : public ::testing::Test {
protected:
    NiceMock<MockTcbInfo> tcbInfo;
    NiceMock<MockPckCertificate> pckCert;
    NiceMock<MockEnclaveIdentity> qeIdentity;
    TestQuote quote;
    Tcb certTcb{std::vector<uint8_t>(16, 0), std::vector<uint8_t>(16, 10), 5};
    std::set<TcbLevel, std::greater<TcbLevel>> tcbLevels;
    std::vector<TdxModuleIdentity> moduleIdentities;
    std::vector<uint8_t> miscselectMask = std::vector<uint8_t>(MISCSELECTMASK_LEN, 0xFF);
    std::vector<uint8_t> attributesMask = std::vector<uint8_t>(ATTRIBUTESELECTMASK_LEN, 0xFF);
    IdentityTcbLevel qeTcbLevel{kQeIsvSvn, kGenericQeDate, TcbStatus::UpToDate, {}};
    std::array<uint8_t, FMSPC_SIZE> fmspc{0x90, 0xC0, 0x6F, 0x00, 0x00, 0x00};
    sgx_ql_qv_supplemental_t generic{};
    std::array<uint8_t, 1024> buffer{};
    uint32_t bufferSize = static_cast<uint32_t>(buffer.size());

    void SetUp() override
    {
        quote.setTeeType(TEE_TYPE_TDX);
        ON_CALL(tcbInfo, getId()).WillByDefault(Return(TcbInfo::TDX_ID));
        ON_CALL(tcbInfo, getVersion()).WillByDefault(Return(3));
        ON_CALL(tcbInfo, getTcbLevels()).WillByDefault(ReturnRef(tcbLevels));
        ON_CALL(tcbInfo, getTcbEvaluationDataNumber()).WillByDefault(Return(kTcbInfoEvalNum));
        ON_CALL(tcbInfo, getTdxModuleIdentities()).WillByDefault(ReturnRef(moduleIdentities));
        ON_CALL(pckCert, getTcb()).WillByDefault(ReturnRef(certTcb));
        ON_CALL(qeIdentity, getMiscselectMask()).WillByDefault(ReturnRef(miscselectMask));
        ON_CALL(qeIdentity, getAttributesMask()).WillByDefault(ReturnRef(attributesMask));

        generic.tcb_level_date_tag = kGenericTcbLevelDate;
        generic.platform_tcb_level_date_tag = kGenericPlatformDate;
        generic.qe_iden_tcb_level_date_tag = kGenericQeDate;
        generic.qe_iden_status = SGX_QL_QV_RESULT_SW_HARDENING_NEEDED;
        generic.tcb_eval_ref_num = kGenericTcbEvalNum;
        generic.qe_iden_tcb_eval_ref_num = kGenericQeEvalNum;
        generic.tcb_date_current = kGenericTcbDateCurrent;
        generic.tcb_status_current = SGX_QL_QV_RESULT_OUT_OF_DATE;
    }

    void addPlatformLevel(const TdxSvn& tdxComponents, const char* status, time_t date)
    {
        tcbLevels.insert(TcbLevel(TcbInfo::TDX_ID, components(svn(5, 5, 5)), components(tdxComponents), 4, status, date, {}));
    }

    quote3_error_t render(sgx_ql_qv_result_t verdict)
    {
        return servtd_set_quote_supplemental_data(quote, pckCert, &tcbInfo, fmspc.data(), fmspc.size(), qeTcbLevel,
                                                  qeIdentity, verdict, generic, buffer.data(), &bufferSize);
    }

    servtd_tdx_quote_suppl_data record() const
    {
        servtd_tdx_quote_suppl_data r;
        std::memcpy(&r, buffer.data(), sizeof(r));
        return r;
    }
};

TEST_F(ServtdRecordTest, TDX_TdReport15_FillsEveryFieldFromItsSource)
{
    // given: a TD report 1.5 quote on TDX Module 1.0 (major version 0, no module identity)
    // whose TEE_TCB_SVN meets the higher platform level and TEE_TCB_SVN2 only the lower one
    quote.setHeaderVersion(QUOTE_VERSION_5);
    quote.setBodyType(static_cast<uint16_t>(BODY_TD_REPORT15_TYPE));
    quote.setTdReport15TeeTcbSvn(svn(8, 0, 8));
    quote.setTdReport15TeeTcbSvn2(svn(3, 0, 3));
    addPlatformLevel(svn(8, 0, 8), "UpToDate", kLevelDateHigh);
    addPlatformLevel(svn(3, 0, 3), "OutOfDate", kLevelDateLow);

    // when
    ASSERT_EQ(render(TEE_QV_RESULT_TD_RELAUNCH_ADVISED), SGX_QL_SUCCESS);
    const auto r = record();

    // then: the version and size come first
    EXPECT_EQ(bufferSize, sizeof(servtd_tdx_quote_suppl_data));
    EXPECT_EQ(value(r.major_version), 0x8001);
    EXPECT_EQ(value(r.minor_version), 0);
    EXPECT_EQ(value(r.size), sizeof(servtd_tdx_quote_suppl_data));
    // the fields the generic supplemental data also has are copied from it...
    EXPECT_EQ(value(r.tcb_level_date_tag), kGenericTcbLevelDate);
    EXPECT_EQ(value(r.tcb_eval_ref_num), kGenericTcbEvalNum);
    EXPECT_EQ(value(r.platform_tcb_level_date_tag), kGenericPlatformDate);
    EXPECT_EQ(value(r.attestation_module_tcb_level_date_tag), kGenericQeDate);
    EXPECT_EQ(value(r.attestation_module_tcb_status), SGX_QL_QV_RESULT_SW_HARDENING_NEEDED);
    EXPECT_EQ(value(r.attestation_module_tcb_eval_ref_num), kGenericQeEvalNum);
    EXPECT_EQ(value(r.tcb_date_current), kGenericTcbDateCurrent);
    EXPECT_EQ(value(r.tcb_status_current), SGX_QL_QV_RESULT_OUT_OF_DATE);
    // ...tcb_status is the verification result, TD relaunch advice included...
    EXPECT_EQ(value(r.tcb_status), TEE_QV_RESULT_TD_RELAUNCH_ADVISED);
    // ...and the rest is evaluated by the Service TD: launch values on TEE_TCB_SVN,
    // current ones on TEE_TCB_SVN2; TDX Module 1.0 reports the platform's
    EXPECT_EQ(value(r.platform_tcb_status), SGX_QL_QV_RESULT_OK);
    EXPECT_EQ(value(r.platform_tcb_eval_ref_num), kTcbInfoEvalNum);
    EXPECT_EQ(value(r.tdx_module_major_ver), 0);
    EXPECT_EQ(value(r.tdx_module_tcb_level_date_tag), kGenericPlatformDate);
    EXPECT_EQ(value(r.tdx_module_tcb_status), SGX_QL_QV_RESULT_OK);
    EXPECT_EQ(value(r.platform_tcb_date_current), kLevelDateLow);
    EXPECT_EQ(value(r.platform_tcb_status_current), SGX_QL_QV_RESULT_OUT_OF_DATE);
    EXPECT_EQ(value(r.tdx_module_tcb_date_current), kLevelDateLow);
    EXPECT_EQ(value(r.tdx_module_tcb_status_current), SGX_QL_QV_RESULT_OUT_OF_DATE);
    EXPECT_EQ(value(r.isv_svn), kQeIsvSvn);
}

TEST_F(ServtdRecordTest, TDX_NoTeeTcbSvn2_CurrentValuesAreTheLaunchValues)
{
    // given: a version 4 quote (TD report 1.0, no TEE_TCB_SVN2)
    quote.setHeaderVersion(QUOTE_VERSION_4);
    quote.setBodyType(static_cast<uint16_t>(BODY_TD_REPORT10_TYPE));
    quote.setTdReport10TeeTcbSvn(svn(8, 0, 8));
    addPlatformLevel(svn(8, 0, 8), "ConfigurationAndSWHardeningNeeded", kLevelDateHigh);

    // when
    ASSERT_EQ(render(SGX_QL_QV_RESULT_CONFIG_AND_SW_HARDENING_NEEDED), SGX_QL_SUCCESS);
    const auto r = record();

    // then: the TD report body is at offset 8, and every status fits its field
    EXPECT_EQ(value(r.quote_body.tee_tcb_svn.tcb_svn[0]), 8);
    EXPECT_EQ(value(r.platform_tcb_status), SGX_QL_QV_RESULT_CONFIG_AND_SW_HARDENING_NEEDED);
    EXPECT_EQ(value(r.platform_tcb_date_current), value(r.platform_tcb_level_date_tag));
    EXPECT_EQ(value(r.platform_tcb_status_current), value(r.platform_tcb_status));
    EXPECT_EQ(value(r.tdx_module_tcb_date_current), value(r.tdx_module_tcb_level_date_tag));
    EXPECT_EQ(value(r.tdx_module_tcb_status_current), value(r.tdx_module_tcb_status));
}

TEST_F(ServtdRecordTest, TDX_ModuleWithIdentity_ReportsItsOwnCurrentLevelEvenIfDated0)
{
    // given: TDX Module major version 1 on both TEE_TCB_SVN and TEE_TCB_SVN2; the
    // module level TEE_TCB_SVN2 matches is dated 1970-01-01 (0), the platform is UpToDate.
    // (On TEE_TCB_SVN such a date fails the generic supplemental data before this.)
    quote.setHeaderVersion(QUOTE_VERSION_5);
    quote.setBodyType(static_cast<uint16_t>(BODY_TD_REPORT15_TYPE));
    quote.setTdReport15TeeTcbSvn(svn(5, 1, 8));
    quote.setTdReport15TeeTcbSvn2(svn(2, 1, 8));
    addPlatformLevel(svn(0, 0, 8), "UpToDate", kLevelDateHigh);
    std::set<TdxModuleTcbLevel, std::greater<TdxModuleTcbLevel>> moduleLevels{
        TdxModuleTcbLevel(TdxModuleTcb(5), kLevelDateHigh, "UpToDate", {}),
        TdxModuleTcbLevel(TdxModuleTcb(2), 0, "OutOfDate", {})};
    moduleIdentities.emplace_back("TDX_01", std::vector<uint8_t>{}, std::vector<uint8_t>{}, std::vector<uint8_t>{},
                                  moduleLevels);

    // when
    ASSERT_EQ(render(TEE_QV_RESULT_TD_RELAUNCH_ADVISED), SGX_QL_SUCCESS);
    const auto r = record();

    // then: the module reports its own levels, not the platform's
    EXPECT_EQ(value(r.tdx_module_major_ver), 1);
    EXPECT_EQ(value(r.tdx_module_svn), 5);
    EXPECT_EQ(value(r.tdx_module_tcb_level_date_tag), kLevelDateHigh);
    EXPECT_EQ(value(r.tdx_module_tcb_status), SGX_QL_QV_RESULT_OK);
    EXPECT_EQ(value(r.tdx_module_tcb_date_current), 0);
    EXPECT_EQ(value(r.tdx_module_tcb_status_current), SGX_QL_QV_RESULT_OUT_OF_DATE);
    EXPECT_EQ(value(r.platform_tcb_status_current), SGX_QL_QV_RESULT_OK);
}

TEST_F(ServtdRecordTest, TDX_StatusWithoutAResultValue_Fails)
{
    quote.setHeaderVersion(QUOTE_VERSION_4);
    quote.setBodyType(static_cast<uint16_t>(BODY_TD_REPORT10_TYPE));
    quote.setTdReport10TeeTcbSvn(svn(8, 0, 8));
    addPlatformLevel(svn(8, 0, 8), "UpToDate", kLevelDateHigh);

    // a verification result that is not a TCB status
    EXPECT_EQ(render(SGX_QL_QV_RESULT_INVALID_SIGNATURE), SGX_QL_ERROR_UNEXPECTED);
    // a combined status on TEE_TCB_SVN2 that is not one
    generic.tcb_status_current = SGX_QL_QV_RESULT_UNSPECIFIED;
    EXPECT_EQ(render(SGX_QL_QV_RESULT_OK), SGX_QL_ERROR_UNEXPECTED);
    // a platform status name with no sgx_ql_qv_result_t value
    generic.tcb_status_current = SGX_QL_QV_RESULT_OK;
    tcbLevels.clear();
    addPlatformLevel(svn(8, 0, 8), "NotATcbStatus", kLevelDateHigh);
    EXPECT_EQ(render(SGX_QL_QV_RESULT_OK), SGX_QL_ERROR_UNEXPECTED);
}

TEST_F(ServtdRecordTest, TDX_BufferSmallerThanTheRecord_Fails)
{
    quote.setHeaderVersion(QUOTE_VERSION_4);
    bufferSize = sizeof(servtd_tdx_quote_suppl_data) - 1;

    EXPECT_EQ(render(SGX_QL_QV_RESULT_OK), SGX_QL_ERROR_INVALID_PARAMETER);
}

} // namespace
