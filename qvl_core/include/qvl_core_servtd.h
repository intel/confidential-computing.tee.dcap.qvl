/*
 * Copyright(c) 2011-2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */
/*
 * Service TD (MigTD) supplemental data for a verified TDX quote, moved from
 * DCAP's servtd_com.h:
 * https://github.com/intel/confidential-computing.tee.dcap/blob/1eaad7772cfc9defe9eda03c6b45d81d59d01dfe/QuoteGeneration/quote_wrapper/servtd_attest/inc/servtd_com.h
 */

#ifndef _QVL_CORE_SERVTD_H_
#define _QVL_CORE_SERVTD_H_

#include <stdint.h>
#include <time.h>
#include <sgx_quote_4.h>
#include <sgx_qve_header.h>
#include <sgx_ql_lib_common.h>

// Same value as qvl_common_defs.h; a different value there is a macro redefinition (deliberate error).
#define FMSPC_SIZE 6

#pragma pack(push, 1)

#define MISCSELECTMASK_LEN 4
#define ATTRIBUTESELECTMASK_LEN 16
// Set in major_version, so this record is not taken for
// sgx_ql_qv_supplemental_t (major_version 3) nor, while the TDX Module major
// version stays below 128, for the unversioned layouts of earlier releases
// (822 bytes; 1014 bytes in DCAP 1.28). Those start with the TD report body,
// whose first two bytes are TEE_TCB_SVN[0] and TEE_TCB_SVN[1]; this one
// starts with its version and size.
#define SERVTD_SUPPL_DATA_VERSION_FLAG 0x8000
#define SERVTD_SUPPL_DATA_MAJOR_VERSION (SERVTD_SUPPL_DATA_VERSION_FLAG | 1)
#define SERVTD_SUPPL_DATA_MINOR_VERSION 0

/*
 * Public ABI of DCAP's Service TD attestation library (servtd_attest): external
 * callers read it by offset, e.g. MigTD's src/attestation/src/lib.rs and
 * src/policy/src/lib.rs (https://github.com/intel/MigTD).
 * Consider backward-compatibility with existing clients on ANY change.
 *
 * Names and values follow sgx_ql_qv_supplemental_t (the generic supplemental
 * data of qvl_core_verify_quote()): a field named as there is copied from the
 * generic supplemental data of the same verification, so it has the same value.
 * The terms are used the same way:
 *   - *_tcb_level_date_tag / *_tcb_status: evaluated on TEE_TCB_SVN (launch);
 *   - *_tcb_date_current / *_tcb_status_current: evaluated on TEE_TCB_SVN2,
 *     the TDX Module SVN after a TD-preserving update. A quote without
 *     TEE_TCB_SVN2 (version 4, or a TD report 1.0 body) reports the launch values;
 *   - *_tcb_eval_ref_num: TCB evaluation data numbers;
 *   - no component prefix: combined over the platform, the TDX Module and the
 *     attestation module. tcb_status is the verification result itself,
 *     including the TD relaunch advice;
 *   - attestation_module_* is the Quoting Enclave, qe_iden_* there.
 *
 * Service TD only, with no generic counterpart:
 *   - platform_tcb_status: the TDX TCB Info TCB level matched by SGX TCB
 *     components, PCE SVN and TDX TCB components on TEE_TCB_SVN (the level
 *     that gives platform_tcb_level_date_tag); platform_tcb_date_current and
 *     platform_tcb_status_current: the level matched on TEE_TCB_SVN2;
 *   - tdx_module_major_ver: TEE_TCB_SVN[1];
 *   - tdx_module_svn and the other tdx_module_* fields: the TDX Module identity
 *     TCB level. A module with major version 0 (TEE_TCB_SVN[1] == 0, i.e. TDX
 *     Module 1.0) has no module identity: its SVN is matched as part of the
 *     platform TCB level, so it reports the platform's date and status, and
 *     tdx_module_svn is 0;
 *   - platform_tcb_eval_ref_num: the TCB Info's (platform and TDX Module);
 *   - pce_svn, sgx_tcb_components, tdx_tcb_components and isv_svn: the
 *     matched TCB levels, not the PCK certificate or QE report.
 *
 * Statuses are sgx_ql_qv_result_t, as in sgx_ql_qv_supplemental_t.
 *
 * major_version, minor_version and size come first. Fields are only appended
 * within a major_version; size is the size filled.
 */
struct servtd_tdx_quote_suppl_data {
        uint16_t                   major_version;                                      /*     0     2 */ /* SERVTD_SUPPL_DATA_MAJOR_VERSION */
        uint16_t                   minor_version;                                      /*     2     2 */
        uint32_t                   size;                                               /*     4     4 */
        sgx_report2_body_t         quote_body;                                         /*     8   584 */
        uint8_t                    fmspc[FMSPC_SIZE];                                  /*   592     6 */
        uint8_t                    tdx_tcb_components[TEE_TCB_SVN_SIZE];               /*   598    16 */
        uint16_t                   pce_svn;                                            /*   614     2 */
        uint8_t                    sgx_tcb_components[TEE_TCB_SVN_SIZE];               /*   616    16 */
        uint8_t                    tdx_module_major_ver;                               /*   632     1 */
        uint8_t                    tdx_module_svn;                                     /*   633     1 */
        sgx_misc_select_t          misc_select;                                        /*   634     4 */
        uint8_t                    misc_select_mask[MISCSELECTMASK_LEN];               /*   638     4 */
        sgx_attributes_t           attributes;                                         /*   642    16 */
        uint8_t                    attributes_mask[ATTRIBUTESELECTMASK_LEN];           /*   658    16 */
        sgx_measurement_t          mr_enclave;                                         /*   674    32 */
        sgx_measurement_t          mr_signer;                                          /*   706    32 */
        sgx_prod_id_t              isv_prod_id;                                        /*   738     2 */
        sgx_isv_svn_t              isv_svn;                                            /*   740     2 */
        time_t                     tcb_level_date_tag;                                 /*   742     8 */
        sgx_ql_qv_result_t         tcb_status;                                         /*   750     4 */
        uint32_t                   tcb_eval_ref_num;                                   /*   754     4 */
        time_t                     platform_tcb_level_date_tag;                        /*   758     8 */
        sgx_ql_qv_result_t         platform_tcb_status;                                /*   766     4 */
        uint32_t                   platform_tcb_eval_ref_num;                          /*   770     4 */
        time_t                     tdx_module_tcb_level_date_tag;                      /*   774     8 */
        sgx_ql_qv_result_t         tdx_module_tcb_status;                              /*   782     4 */
        time_t                     attestation_module_tcb_level_date_tag;              /*   786     8 */
        sgx_ql_qv_result_t         attestation_module_tcb_status;                      /*   794     4 */
        uint32_t                   attestation_module_tcb_eval_ref_num;                /*   798     4 */
        time_t                     tcb_date_current;                                   /*   802     8 */
        sgx_ql_qv_result_t         tcb_status_current;                                 /*   810     4 */
        time_t                     platform_tcb_date_current;                          /*   814     8 */
        sgx_ql_qv_result_t         platform_tcb_status_current;                        /*   822     4 */
        time_t                     tdx_module_tcb_date_current;                        /*   826     8 */
        sgx_ql_qv_result_t         tdx_module_tcb_status_current;                      /*   834     4 */
                                                                                       /* size: 838 */
};

#pragma pack(pop)

#if defined(__cplusplus)
extern "C" {
#endif

/**
 * Verify a TDX quote and render the result as servtd_tdx_quote_suppl_data.
 *
 * @param p_quote               [IN] TDX quote.
 * @param quote_size            [IN] Size of p_quote in bytes.
 * @param collateral            [IN] Verification collateral for the quote.
 * @param root_pub_key          [IN] Trusted root public key.
 * @param root_pub_key_size     [IN] Size of root_pub_key in bytes.
 * @param p_td_report_body      [OUT] Receives servtd_tdx_quote_suppl_data.
 * @param p_td_report_body_size [IN/OUT] Size of p_td_report_body, at least
 *                              sizeof(servtd_tdx_quote_suppl_data); set to
 *                              that size on success.
 *
 * @return SGX_QL_SUCCESS, SGX_QL_ERROR_INVALID_PARAMETER,
 *         SGX_QL_ERROR_OUT_OF_MEMORY, or the error from verifying the quote or
 *         rendering the result (SGX_QL_ERROR_UNEXPECTED for a TCB status with no
 *         sgx_ql_qv_result_t value).
 *
 * p_td_report_body is zeroed on success before it is filled, and again if
 * rendering fails; it is left untouched if the verification itself fails.
 */
quote3_error_t qvl_core_servtd_verify_quote(
    const uint8_t *p_quote,
    uint32_t quote_size,
    const struct _sgx_ql_qve_collateral_t *collateral,
    const uint8_t *root_pub_key,
    uint32_t root_pub_key_size,
    uint8_t *p_td_report_body,
    uint32_t *p_td_report_body_size);

#if defined(__cplusplus)
}
#endif

#endif //_QVL_CORE_SERVTD_H_
