/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/*
 * Service TD (MigTD) rendering of a verified TDX quote, moved from DCAP's
 * servtd_qve.cpp. Collateral fetching stays in DCAP's Service TD glue.
 * https://github.com/intel/confidential-computing.tee.dcap/blob/1eaad7772cfc9defe9eda03c6b45d81d59d01dfe/ae/QvE/qve/servtd_qve.cpp
 */

#include "qvl_compat_mem_s.h"

#ifdef SERVTD_ATTEST
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wredundant-decls"  //FIXME(pre-existing): tlibcxx redeclares mbsnrtowcs()/wcsnrtombs(); same workaround as qvl_core.cpp.
#include <string>
#pragma GCC diagnostic pop
#endif

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <string>
#include "QuoteVerification/Quote.h"
#include "SgxEcdsaAttestation/AttestationParsers.h"
#include <sgx_qve_header.h>
#include "qvl_common_defs.h"
// Captured before qvl_core_servtd.h redefines FMSPC_SIZE; checked below. Keep both includes here.
static constexpr int kCommonDefsFmspcSize = FMSPC_SIZE;

#include <memory>
#include <new>

#include "qvl_core.h"
#include "qvl_verify_details.h"
#include "qve_logic.h"
#include "qvl_core_servtd_tcb.h"
#include "qvl_core_servtd.h"

// TD_REPORT10_BYTE_LEN
using namespace intel::sgx::dcap;
using namespace intel::sgx::dcap::parser;
using namespace intel::sgx::dcap::constants;

// Callers size-check against sgx_report2_body_t, the public type of the same report.
static_assert(sizeof(sgx_report2_body_t) == TD_REPORT10_BYTE_LEN, "TD report 1.0 size mismatch");
static_assert(sizeof(servtd_tdx_quote_suppl_data) == 838, "servtd_tdx_quote_suppl_data is MigTD's ABI");
// MigTD passes a 1024-byte buffer (DCAP's TDX_MIGR_SUPPL_DATA_SIZE).
static_assert(sizeof(servtd_tdx_quote_suppl_data) <= 1024, "servtd_tdx_quote_suppl_data outgrew MigTD's buffer");
// The offsets documented in qvl_core_servtd.h: callers read the record by offset.
#define SERVTD_ASSERT_OFFSET(field, offset) \
    static_assert(offsetof(servtd_tdx_quote_suppl_data, field) == (offset), #field " moved: callers read it by offset")
SERVTD_ASSERT_OFFSET(major_version, 0);
SERVTD_ASSERT_OFFSET(minor_version, 2);
SERVTD_ASSERT_OFFSET(size, 4);
SERVTD_ASSERT_OFFSET(quote_body, 8);
SERVTD_ASSERT_OFFSET(isv_svn, 740);
SERVTD_ASSERT_OFFSET(tcb_level_date_tag, 742);
SERVTD_ASSERT_OFFSET(tcb_status, 750);
SERVTD_ASSERT_OFFSET(tcb_eval_ref_num, 754);
SERVTD_ASSERT_OFFSET(platform_tcb_level_date_tag, 758);
SERVTD_ASSERT_OFFSET(platform_tcb_status, 766);
SERVTD_ASSERT_OFFSET(platform_tcb_eval_ref_num, 770);
SERVTD_ASSERT_OFFSET(tdx_module_tcb_level_date_tag, 774);
SERVTD_ASSERT_OFFSET(tdx_module_tcb_status, 782);
SERVTD_ASSERT_OFFSET(attestation_module_tcb_level_date_tag, 786);
SERVTD_ASSERT_OFFSET(attestation_module_tcb_status, 794);
SERVTD_ASSERT_OFFSET(attestation_module_tcb_eval_ref_num, 798);
SERVTD_ASSERT_OFFSET(tcb_date_current, 802);
SERVTD_ASSERT_OFFSET(tcb_status_current, 810);
SERVTD_ASSERT_OFFSET(platform_tcb_date_current, 814);
SERVTD_ASSERT_OFFSET(platform_tcb_status_current, 822);
SERVTD_ASSERT_OFFSET(tdx_module_tcb_date_current, 826);
SERVTD_ASSERT_OFFSET(tdx_module_tcb_status_current, 834);
#undef SERVTD_ASSERT_OFFSET
static_assert(kCommonDefsFmspcSize == FMSPC_SIZE, "FMSPC_SIZE differs between qvl_common_defs.h and qvl_core_servtd.h");

// tcbDate/tcbStatus are left at 0/empty for a TDX Module without a module
// identity (servtd_tcb::hasTdxModuleIdentity()); callers substitute the
// platform's for them.
static int getTdxModuleTcblevel(const json::TcbInfo* tcbInfo,
    const Quote& quote, const std::array<uint8_t, 16>& teeTcbSvn,
    uint8_t& tcbLevel, time_t& tcbDate, std::string& tcbStatus)
{
    const auto& tdxModuleVersion = teeTcbSvn[1];
    const auto& tdxModuleIsvSvn = teeTcbSvn[0];
    tcbLevel = 0;
    tcbDate = 0;
    tcbStatus.clear();

    if (!servtd_tcb::hasTdxModuleIdentity(quote, teeTcbSvn))
    {
        return 0;
    }

    const std::string tdxModuleIdentityId = "TDX_" + bytesToHexString({ tdxModuleVersion });

    const auto& found = std::find_if(tcbInfo->getTdxModuleIdentities().begin(),
        tcbInfo->getTdxModuleIdentities().end(),
        [&](const auto& tdxModuleIdentity)
        {
            std::string id = tdxModuleIdentity.getId();
            std::transform(id.begin(), id.end(), id.begin(),
                ::toupper); // convert to uppercase
            return (id == tdxModuleIdentityId);
        });
    if (found == std::end(tcbInfo->getTdxModuleIdentities())) {
        return -1;
    }
    const auto& foundTdxModuleTcbLevel = std::find_if(found->getTcbLevels().begin(),
        found->getTcbLevels().end(),
        [&](const auto& tdxModuleTcbLevel)
        {
            return tdxModuleIsvSvn >= tdxModuleTcbLevel.getTcb().getIsvSvn();
        });
    if (foundTdxModuleTcbLevel == std::end(found->getTcbLevels()))
    {
        return -1;
    }
    tcbLevel = static_cast<uint8_t>(foundTdxModuleTcbLevel->getTcb().getIsvSvn());
    tcbDate = foundTdxModuleTcbLevel->getTcbDate();
    tcbStatus = foundTdxModuleTcbLevel->getStatus();
    return 0;
}

// The sgx_ql_qv_result_t of a TCB status name; SGX_QL_QV_RESULT_UNSPECIFIED if the name is not one.
// Callers assign the result by value: the record is packed, so its status fields may be misaligned.
static sgx_ql_qv_result_t toTcbStatus(const std::string& status)
{
    return tcb_status_string_to_ql_qve_result(status.c_str());
}

// True if the verification result is a TCB status.
static constexpr bool isTcbStatus(sgx_ql_qv_result_t result)
{
    switch (result) {
        case SGX_QL_QV_RESULT_OK:
        case SGX_QL_QV_RESULT_SW_HARDENING_NEEDED:
        case SGX_QL_QV_RESULT_CONFIG_NEEDED:
        case SGX_QL_QV_RESULT_CONFIG_AND_SW_HARDENING_NEEDED:
        case SGX_QL_QV_RESULT_OUT_OF_DATE:
        case SGX_QL_QV_RESULT_OUT_OF_DATE_CONFIG_NEEDED:
        case SGX_QL_QV_RESULT_REVOKED:
        case TEE_QV_RESULT_TD_RELAUNCH_ADVISED:
        case TEE_QV_RESULT_TD_RELAUNCH_ADVISED_CONFIG_NEEDED:
            return true;
        default:
            return false;
    }
}

/**
    * @brief Get the matching QE TCB level based on ISVSVN
    * @param enclaveIdentity The QE identity
    * @param quote The quote object containing ISVSVN information
    * @return The matching TCB level object if found, otherwise throws an exception
*/
static json::IdentityTcbLevel getMatchingQETcbLevel(const json::EnclaveIdentity &enclaveIdentity, const Quote& quote) {

    // Get matching QE identity TCB levels.
    const auto& qe_identity_tcb_levels = enclaveIdentity.getIdentityTcbLevels();

    // Ensure the QE identity has at least one TCBLevel.
    if (qe_identity_tcb_levels.empty()) {
        throw SGX_QL_QEIDENTITY_UNSUPPORTED_FORMAT;  //FIXME(pre-existing): throws raw integer error code. Consider throwing a proper exception, descended from std::exception
    }

    const json::IdentityTcbLevel * matchingTCBLevel = nullptr;

    // The premise of this code is that the server returns a sequence ordered from top to bottom, and
    // we need to find the largest TCB level among the TCB Levels smaller than ours based on ISVSVN.
    for (const auto& tcbLevel : qe_identity_tcb_levels) {
        if (tcbLevel.getIsvsvn() <= quote.getQeReport().isvSvn) {
            matchingTCBLevel = &tcbLevel;
            break;
        }
    }
    if (matchingTCBLevel){
        return *matchingTCBLevel;
    }

    throw SGX_QL_TCBINFO_UNSUPPORTED_FORMAT;  //FIXME(pre-existing): throws raw integer error code. Consider throwing a proper exception, descended from std::exception
}

/**
 * @brief Render a completed verification as the MigTD supplemental data blob.
 *
 * @return Status code of the operation, one of:
 *      - SGX_QL_SUCCESS
 *      - SGX_QL_TCBINFO_UNSUPPORTED_FORMAT
 */
static quote3_error_t servtd_set_quote_supplemental_data(
    const Quote &quote, const x509::PckCertificate &pckCert,
    const json::TcbInfo *tcb_info_obj, const uint8_t *p_fmspc, size_t p_fmspc_size,
    const json::IdentityTcbLevel &qe_tcb_info, const json::EnclaveIdentity &enclaveIdentity,
    sgx_ql_qv_result_t quote_verification_result, const sgx_ql_qv_supplemental_t &supplemental,
    uint8_t *p_servtd_supplemental_data,
    uint32_t *p_servtd_supplemental_data_size) {

    if (tcb_info_obj == NULL) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    if (p_fmspc == NULL || p_fmspc_size != FMSPC_SIZE) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    if (p_servtd_supplemental_data == NULL ||
        p_servtd_supplemental_data_size == NULL) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    if ((*p_servtd_supplemental_data_size) <
        sizeof(struct servtd_tdx_quote_suppl_data)) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }
    if (quote.getHeader().teeType != intel::sgx::dcap::constants::TEE_TYPE_TDX) {
        return SGX_QL_QUOTE_FORMAT_UNSUPPORTED;
    }
    struct servtd_tdx_quote_suppl_data *p_servtd_suppl_data =
        reinterpret_cast<struct servtd_tdx_quote_suppl_data *>(
            p_servtd_supplemental_data);

    // Hint: Always return sgx_report2_body_t(584 bytes) per design
    // For V4 quote return sgx_report2_body_t directly, for V5 quote return
    // report body w/o mr_servicetd & tee_tcb_svn2

    if (memcpy_s(reinterpret_cast<uint8_t *>(&p_servtd_suppl_data->quote_body),
                 sizeof(p_servtd_suppl_data->quote_body),
                 reinterpret_cast<const uint8_t *>(&(quote.getTdReport10())),
                 intel::sgx::dcap::constants::TD_REPORT10_BYTE_LEN) != 0) {
        return SGX_QL_ERROR_UNEXPECTED;
    }

    if (memcpy_s(p_servtd_suppl_data->fmspc, FMSPC_SIZE, p_fmspc,
                 p_fmspc_size) != 0) {
        return SGX_QL_ERROR_UNEXPECTED;
    }
    // get platform TCB date and TCB level in TCB Info
    //
    auto tcb = getMatchingTcbLevel(tcb_info_obj, pckCert, quote);
    auto tdx_svn = tcb.getTdxTcbComponents();
    if (tdx_svn.size() == SGX_CPUSVN_SIZE) {
        for (size_t i = 0; i < SGX_CPUSVN_SIZE; i++) {
            p_servtd_suppl_data->tdx_tcb_components[i] = tdx_svn[i].getSvn();
        }
    }
    p_servtd_suppl_data->pce_svn = static_cast<uint16_t>(tcb.getPceSvn());
    auto sgx_svn = tcb.getSgxTcbComponents();
    if (sgx_svn.size() == SGX_CPUSVN_SIZE) {
        for (size_t i = 0; i < SGX_CPUSVN_SIZE; i++) {
            p_servtd_suppl_data->sgx_tcb_components[i] = sgx_svn[i].getSvn();
        }
    }

    // Named as in the generic supplemental data of this verification: copied from it.
    p_servtd_suppl_data->tcb_level_date_tag = supplemental.tcb_level_date_tag;
    p_servtd_suppl_data->platform_tcb_level_date_tag = supplemental.platform_tcb_level_date_tag;
    p_servtd_suppl_data->attestation_module_tcb_level_date_tag = supplemental.qe_iden_tcb_level_date_tag;
    p_servtd_suppl_data->attestation_module_tcb_status = supplemental.qe_iden_status;
    p_servtd_suppl_data->tcb_eval_ref_num = supplemental.tcb_eval_ref_num;
    p_servtd_suppl_data->attestation_module_tcb_eval_ref_num = supplemental.qe_iden_tcb_eval_ref_num;
    p_servtd_suppl_data->tcb_date_current = supplemental.tcb_date_current;
    p_servtd_suppl_data->tcb_status_current = supplemental.tcb_status_current;
    if (!isTcbStatus(quote_verification_result) || !isTcbStatus(supplemental.qe_iden_status) ||
        !isTcbStatus(supplemental.tcb_status_current)) {
        return SGX_QL_ERROR_UNEXPECTED;
    }
    p_servtd_suppl_data->tcb_status = quote_verification_result;

    // Service TD only. The platform status is that of the TCB level that gives
    // platform_tcb_level_date_tag.
    auto st = tcb.getStatus();
    const sgx_ql_qv_result_t platform_status = toTcbStatus(st);
    if (platform_status == SGX_QL_QV_RESULT_UNSPECIFIED) {
        return SGX_QL_ERROR_UNEXPECTED;
    }
    p_servtd_suppl_data->platform_tcb_status = platform_status;
    p_servtd_suppl_data->platform_tcb_eval_ref_num = tcb_info_obj->getTcbEvaluationDataNumber();

    // TDX Module major version and matched module TCB date and status.
    p_servtd_suppl_data->tdx_module_major_ver = quote.getTeeTcbSvn()[1];
    uint8_t matchedTcbLevel = 0;
    time_t tdx_module_tcb_date = 0;
    std::string tdx_module_tcb_status;
    auto ret = getTdxModuleTcblevel(tcb_info_obj, quote, quote.getTeeTcbSvn(), matchedTcbLevel,
                                    tdx_module_tcb_date, tdx_module_tcb_status);
    // For the quote with TDX module major is 0, fill svn with 0
    if (ret == 0) {
        p_servtd_suppl_data->tdx_module_svn = matchedTcbLevel;
    }
    else {
        return SGX_QL_TDX_MODULE_MISMATCH;
    }

    // A TDX Module with major version 0 (TDX Module 1.0) has no module identity:
    // its SVN is matched as part of the platform TCB level, so that level's date
    // and status are the module's. Decided by the major version rather than by
    // a zero date: a module TCB level dated 1970-01-01 also parses to 0.
    const bool module_has_identity = servtd_tcb::hasTdxModuleIdentity(quote, quote.getTeeTcbSvn());
    p_servtd_suppl_data->tdx_module_tcb_level_date_tag =
        module_has_identity ? tdx_module_tcb_date : p_servtd_suppl_data->platform_tcb_level_date_tag;
    const sgx_ql_qv_result_t tdx_module_status = toTcbStatus(module_has_identity ? tdx_module_tcb_status : st);
    if (tdx_module_status == SGX_QL_QV_RESULT_UNSPECIFIED) {
        return SGX_QL_ERROR_UNEXPECTED;
    }
    p_servtd_suppl_data->tdx_module_tcb_status = tdx_module_status;

    // Same evaluation on TEE_TCB_SVN2, gated as in generic QVL (TcbLevelCheck.cpp).
    // The attestation module does not depend on TEE_TCB_SVN2.
    if (quote.getBody().bodyType >= intel::sgx::dcap::constants::BODY_TD_REPORT15_TYPE) {
        const auto& teeTcbSvn2 = quote.getTeeTcbSvn2();
        const auto& tcb2 = servtd_tcb::getMatchingTcbLevel(tcb_info_obj, pckCert, quote, teeTcbSvn2);
        uint8_t matchedTcbLevel2 = 0;
        time_t tdx_module_tcb_date2 = 0;
        std::string tdx_module_tcb_status2;
        if (getTdxModuleTcblevel(tcb_info_obj, quote, teeTcbSvn2, matchedTcbLevel2,
                                 tdx_module_tcb_date2, tdx_module_tcb_status2) != 0) {
            return SGX_QL_TDX_MODULE_MISMATCH;
        }
        const bool module_has_identity2 = servtd_tcb::hasTdxModuleIdentity(quote, teeTcbSvn2);
        p_servtd_suppl_data->platform_tcb_date_current = tcb2.getTcbDate();
        p_servtd_suppl_data->tdx_module_tcb_date_current =
            module_has_identity2 ? tdx_module_tcb_date2 : p_servtd_suppl_data->platform_tcb_date_current;
        const sgx_ql_qv_result_t platform_status2 = toTcbStatus(tcb2.getStatus());
        const sgx_ql_qv_result_t tdx_module_status2 =
            toTcbStatus(module_has_identity2 ? tdx_module_tcb_status2 : tcb2.getStatus());
        if (platform_status2 == SGX_QL_QV_RESULT_UNSPECIFIED ||
            tdx_module_status2 == SGX_QL_QV_RESULT_UNSPECIFIED) {
            return SGX_QL_ERROR_UNEXPECTED;
        }
        p_servtd_suppl_data->platform_tcb_status_current = platform_status2;
        p_servtd_suppl_data->tdx_module_tcb_status_current = tdx_module_status2;
    }
    else {
        // No TEE_TCB_SVN2 (quote v4 or TD report 1.0): the quote cannot report a
        // TD-preserving update, so the launch values are also the current ones,
        // as in the generic supplemental data.
        p_servtd_suppl_data->platform_tcb_date_current = p_servtd_suppl_data->platform_tcb_level_date_tag;
        p_servtd_suppl_data->tdx_module_tcb_date_current = p_servtd_suppl_data->tdx_module_tcb_level_date_tag;
        p_servtd_suppl_data->platform_tcb_status_current = p_servtd_suppl_data->platform_tcb_status;
        p_servtd_suppl_data->tdx_module_tcb_status_current = p_servtd_suppl_data->tdx_module_tcb_status;
    }

    p_servtd_suppl_data->major_version = SERVTD_SUPPL_DATA_MAJOR_VERSION;
    p_servtd_suppl_data->minor_version = SERVTD_SUPPL_DATA_MINOR_VERSION;
    p_servtd_suppl_data->size = sizeof(servtd_tdx_quote_suppl_data);

    auto qe_report = quote.getQeReport();
    p_servtd_suppl_data->misc_select = qe_report.miscSelect;
    auto misc_mask = enclaveIdentity.getMiscselectMask();
    if(misc_mask.size() == MISCSELECTMASK_LEN) {
        std::copy(misc_mask.begin(), misc_mask.end(), p_servtd_suppl_data->misc_select_mask);
    }
    if (memcpy_s(&(p_servtd_suppl_data->attributes),
                 sizeof(p_servtd_suppl_data->attributes),
                 qe_report.attributes.data(),
                 sizeof(qe_report.attributes)) != 0) {
        return SGX_QL_ERROR_UNEXPECTED;
    }

    auto attr_mask = enclaveIdentity.getAttributesMask();
    if(attr_mask.size() == ATTRIBUTESELECTMASK_LEN) {
        std::copy(attr_mask.begin(), attr_mask.end(), p_servtd_suppl_data->attributes_mask);
    }

    if (memcpy_s(p_servtd_suppl_data->mr_enclave.m,
                 sizeof(p_servtd_suppl_data->mr_enclave.m),
                 qe_report.mrEnclave.data(),
                 sizeof(qe_report.mrEnclave)) != 0) {
        return SGX_QL_ERROR_UNEXPECTED;
    }
    if (memcpy_s(p_servtd_suppl_data->mr_signer.m,
                 sizeof(p_servtd_suppl_data->mr_signer.m),
                 qe_report.mrSigner.data(), sizeof(qe_report.mrSigner)) != 0) {
        return SGX_QL_ERROR_UNEXPECTED;
    }
    p_servtd_suppl_data->isv_prod_id = qe_report.isvProdID;
    p_servtd_suppl_data->isv_svn =
        static_cast<uint16_t>(qe_tcb_info.getIsvsvn());
    *p_servtd_supplemental_data_size =
        sizeof(struct servtd_tdx_quote_suppl_data);
    return SGX_QL_SUCCESS;
}

quote3_error_t qvl_core_servtd_verify_quote(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const struct _sgx_ql_qve_collateral_t *collateral,
    const uint8_t *root_pub_key,
    uint32_t root_pub_key_size,
    uint8_t *p_td_report_body,
    uint32_t *p_td_report_body_size) {

    if (p_quote == NULL || root_pub_key == NULL || root_pub_key_size == 0 ||
        p_td_report_body == NULL || p_td_report_body_size == NULL ||
        (*p_td_report_body_size) < sizeof(servtd_tdx_quote_suppl_data)) {
        return SGX_QL_ERROR_INVALID_PARAMETER;
    }

    uint32_t collateral_expiration_status;
    sgx_ql_qv_result_t quote_verification_result;

    qvl_verification_details_t details;
    // The generic supplemental data supplies the values named as in sgx_ql_qv_supplemental_t.
    // Not std::make_unique: no exception may leave this C entry point.
    std::unique_ptr<sgx_ql_qv_supplemental_t> supplemental(new (std::nothrow) sgx_ql_qv_supplemental_t());
    if (!supplemental) {
        return SGX_QL_ERROR_OUT_OF_MEMORY;
    }
    supplemental->major_version = SUPPLEMENTAL_DATA_VERSION;
    supplemental->minor_version = SUPPLEMENTAL_V3_LATEST_MINOR_VERSION;
    quote3_error_t ret = qvl_core_verify_quote_with_details(
            p_quote,
            quote_size,
            collateral,
            1, //expiration_check_date, just set to 1 to pass sanity check
            &collateral_expiration_status,
            &quote_verification_result,
            sizeof(sgx_ql_qv_supplemental_t),
            reinterpret_cast<uint8_t*>(supplemental.get()),
            root_pub_key,
            root_pub_key_size,
            &details);

    if (ret == SGX_QL_SUCCESS) {
        memset(p_td_report_body, 0, *p_td_report_body_size);
        try
        {
            // Get the TCB level matching the ISVSVN in the quote.
            auto qe_tcb = getMatchingQETcbLevel(details.qe_identity, details.quote);

            ret = servtd_set_quote_supplemental_data(
                details.quote, *details.pck_cert, &details.tcb_info,
                details.fmspc, FMSPC_SIZE, qe_tcb, details.qe_identity,
                quote_verification_result, *supplemental, p_td_report_body, p_td_report_body_size);
        }
        catch (...)  // FIXME(pre-existing): getMatchingQETcbLevel/getMatchingTcbLevel throw raw quote3_error_t, not std::exception
        {
            ret = SGX_QL_ERROR_UNEXPECTED;
        }
        if (ret != SGX_QL_SUCCESS) {
            memset(p_td_report_body, 0, *p_td_report_body_size);
        }
    }

    return ret;
}
