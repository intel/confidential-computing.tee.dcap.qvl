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
#include <cstring>
#include <string>
#include "QuoteVerification/Quote.h"
#include "SgxEcdsaAttestation/AttestationParsers.h"
#include <sgx_qve_header.h>
#include "qvl_common_defs.h"
// Captured before qvl_core_servtd.h redefines FMSPC_SIZE; checked below. Keep both includes here.
static constexpr int kCommonDefsFmspcSize = FMSPC_SIZE;

#include "qvl_core.h"
#include "qvl_verify_details.h"
#include "qve_logic.h"
#include "qvl_core_servtd.h"

// TD_REPORT10_BYTE_LEN
using namespace intel::sgx::dcap;
using namespace intel::sgx::dcap::parser;
using namespace intel::sgx::dcap::constants;

// Callers size-check against sgx_report2_body_t, the public type of the same report.
static_assert(sizeof(sgx_report2_body_t) == TD_REPORT10_BYTE_LEN, "TD report 1.0 size mismatch");
static_assert(sizeof(servtd_tdx_quote_suppl_data) == 822, "servtd_tdx_quote_suppl_data is MigTD's ABI");
static_assert(kCommonDefsFmspcSize == FMSPC_SIZE, "FMSPC_SIZE differs between qvl_common_defs.h and qvl_core_servtd.h");

// tcbDate is left at 0 for the unversioned-module sentinel path (quote v>=4
// with TEE_TCB_SVN[1]==0); callers use that as "no module date to fold in".
static int getTdxModuleTcblevel(const json::TcbInfo* tcbInfo,
    const Quote& quote, uint8_t& tcbLevel, time_t& tcbDate)
{
    const auto& tdxModuleVersion = quote.getTeeTcbSvn()[1];
    const auto& tdxModuleIsvSvn = quote.getTeeTcbSvn()[0];
    tcbLevel = 0;
    tcbDate = 0;

    if (quote.getHeader().version > intel::sgx::dcap::constants::QUOTE_VERSION_3 && tdxModuleVersion == 0)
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
    return 0;
}

static constexpr const char* tcbStatusToString(TcbStatus status)
{
    switch (status) {
        case TcbStatus::UpToDate:                     return "UpToDate";
        case TcbStatus::ConfigurationNeeded:          return "ConfigurationNeeded";
        case TcbStatus::OutOfDate:                    return "OutOfDate";
        case TcbStatus::OutOfDateConfigurationNeeded: return "OutOfDateConfigurationNeeded";
        case TcbStatus::Revoked:                      return "Revoked";
        default:                                      return "Unknown";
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
    const json::IdentityTcbLevel &qe_tcb_info, const json::EnclaveIdentity &enclaveIdentity, uint8_t *p_servtd_supplemental_data,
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

    if (memcpy_s(reinterpret_cast<uint8_t *>(p_servtd_suppl_data),
                 sizeof(sgx_report2_body_t),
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

    p_servtd_suppl_data->platform_tcb_date = tcb.getTcbDate();

    auto st = tcb.getStatus();
    size_t len = st.length();

    if (len > TCB_STATUS_LEN - 1)
        return SGX_QL_ERROR_UNEXPECTED;

    std::copy_n(st.c_str(), len, p_servtd_suppl_data->tcb_status);
    p_servtd_suppl_data->tcb_status[len] = '\0';

    // Get QE TCB date and TCB status
    p_servtd_suppl_data->qe_tcb_date = qe_tcb_info.getTcbDate();

    auto qe_st = qe_tcb_info.getTcbStatus();
    const char* qe_status_str = tcbStatusToString(qe_st);
    size_t qe_status_len = strlen(qe_status_str);

    if (qe_status_len > TCB_STATUS_LEN - 1) {
        return SGX_QL_ERROR_UNEXPECTED;
    }

    std::copy_n(qe_status_str, qe_status_len, p_servtd_suppl_data->qe_tcb_status);

    p_servtd_suppl_data->qe_tcb_status[qe_status_len] = '\0';

    // Get Tdx Module major version and matched module TCB date. The date is
    // non-zero only for versioned modules (TEE_TCB_SVN[1] > 0); it participates
    // in the effective tcb_date below, matching generic QVL (EvaluateTcb.cpp)
    // and Intel TDX TCB Info V4.
    p_servtd_suppl_data->tdx_module_major_ver = quote.getTeeTcbSvn()[1];
    uint8_t matchedTcbLevel = 0;
    time_t tdx_module_tcb_date = 0;
    auto ret = getTdxModuleTcblevel(tcb_info_obj, quote, matchedTcbLevel, tdx_module_tcb_date);
    // For the quote with TDX module major is 0, fill svn with 0
    if (ret == 0) {
        p_servtd_suppl_data->tdx_module_svn = matchedTcbLevel;
    }
    else {
        return SGX_QL_TDX_MODULE_MISMATCH;
    }

    p_servtd_suppl_data->tcb_date = std::min(p_servtd_suppl_data->platform_tcb_date,
                                             p_servtd_suppl_data->qe_tcb_date);
    if (tdx_module_tcb_date != 0) {
        p_servtd_suppl_data->tcb_date = std::min(p_servtd_suppl_data->tcb_date,
                                                 tdx_module_tcb_date);
    }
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
    quote3_error_t ret = qvl_core_verify_quote_with_details(
            p_quote,
            quote_size,
            collateral,
            1, //expiration_check_date, just set to 1 to pass sanity check
            &collateral_expiration_status,
            &quote_verification_result,
            0,    // supplemental data size
            NULL, // supplemental data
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
                p_td_report_body, p_td_report_body_size);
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
