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
#define TCB_STATUS_LEN  32
// Fits every TCB status name, the longest being "TDRelaunchAdvisedConfigurationNeeded" (36 characters).
// TCB_STATUS_LEN does not: "ConfigurationAndSWHardeningNeeded" is 33 characters.
#define TCB_STATUS_EX_LEN  40
// Written instead of a TCB status name that does not fit its field. Not a TCB status.
#define TCB_STATUS_NAME_TOO_LONG "ERR_StatusNameTooLong"

/*
 * Public ABI of DCAP's Service TD attestation library (servtd_attest): external
 * callers read it by offset, e.g. MigTD's src/attestation/src/lib.rs and
 * src/policy/src/lib.rs (https://github.com/intel/MigTD).
 * Consider backward-compatibility with existing clients on ANY change.
 *
 * Per-component TCB evaluation. Each component reports the tcbDate and the
 * tcbStatus of the TCB level it matched in the collateral:
 *   - platform: the TDX TCB Info TCB level (SGX TCB components, PCE SVN and
 *     TDX TCB components);
 *   - TDX Module: the TDX Module identity TCB level. An unversioned module
 *     (TEE_TCB_SVN[1] == 0) has no module identity; its SVN is matched as part
 *     of the platform TCB level, so it reports the platform's date and status;
 *   - attestation module: the Quoting Enclave identity TCB level.
 * tcb_date / tcb_date_current are the minimum over the three components.
 *
 * tcb_status is the combined status: the verification result of
 * qvl_core_verify_quote() for the same quote and collateral, over the platform,
 * the TDX Module and the attestation module, including the TD relaunch advice
 * that compares TEE_TCB_SVN with TEE_TCB_SVN2. platform_tcb_status and
 * platform_tcb_status_current are the platform's only.
 *
 * There is no combined status on TEE_TCB_SVN2 (tcb_status_current in the
 * generic supplemental data): a TCB_STATUS_EX_LEN string would not fit the
 * 1024-byte buffer MigTD passes. A caller derives it from
 * platform_tcb_status_current, tdx_module_tcb_status_current and
 * attestation_module_tcb_status the way qvl_core_verify_quote() combines
 * statuses: start from the platform status; if either of the other two is
 * "OutOfDate", "UpToDate" and "SWHardeningNeeded" become "OutOfDate", and
 * "ConfigurationNeeded" and "ConfigurationAndSWHardeningNeeded" become
 * "OutOfDateConfigurationNeeded"; if either is "Revoked", the result is
 * "Revoked". As in the generic supplemental data, it carries no TD relaunch
 * advice.
 *
 * A status name that does not fit its field is replaced by
 * TCB_STATUS_NAME_TOO_LONG ("ERR_StatusNameTooLong") rather than failing the
 * verification. Today that happens only in platform_tcb_status, which is
 * TCB_STATUS_LEN bytes for compatibility, and only for
 * "ConfigurationAndSWHardeningNeeded"; the TCB_STATUS_EX_LEN fields hold every
 * current name.
 *
 * The *_current fields repeat the evaluation on TEE_TCB_SVN2, the TDX Module SVN
 * after a TD-preserving update, as tcb_date_current does in the generic
 * supplemental data. A quote without TEE_TCB_SVN2 (version 4, or a TD report
 * 1.0 body) cannot report such an update, so its *_current fields equal their
 * TEE_TCB_SVN counterparts.
 *
 * Status fields are NUL-terminated TCB status names as in the collateral.
 */
struct servtd_tdx_quote_suppl_data {
        sgx_report2_body_t         quote_body;           /*     0   584 */
        uint8_t                    fmspc[FMSPC_SIZE];             /*   584     6 */
        uint8_t                    tdx_tcb_components[TEE_TCB_SVN_SIZE]; /*   590    16 */
        uint16_t                   pce_svn;              /*   606     2 */
        uint8_t                    sgx_tcb_components[TEE_TCB_SVN_SIZE]; /*   608    16 */
        uint8_t                    tdx_module_major_ver; /*   624     1 */
        uint8_t                    tdx_module_svn;       /*   625     1 */
        sgx_misc_select_t          misc_select;          /*   626     4 */
        uint8_t                    misc_select_mask[MISCSELECTMASK_LEN];     /*   630     4 */
        sgx_attributes_t           attributes;           /*   634    16 */
        uint8_t                    attributes_mask[ATTRIBUTESELECTMASK_LEN];  /*   650    16 */
        sgx_measurement_t          mr_enclave;           /*   666    32 */
        sgx_measurement_t          mr_signer;            /*   698    32 */
        sgx_prod_id_t              isv_prod_id;          /*   730     2 */
        sgx_isv_svn_t              isv_svn;              /*   732     2 */
        time_t                     tcb_date;             /*   734     8 */ /* min(platform_tcb_date, attestation_module_tcb_date, tdx_module_tcb_date) */
        char                       platform_tcb_status[TCB_STATUS_LEN];  /*   742    32 */ /* Platform only; formerly tcb_status. "ConfigurationAndSWHardeningNeeded" does not fit: TCB_STATUS_NAME_TOO_LONG is written instead */
        time_t                     platform_tcb_date;    /*   774     8 */
        time_t                     attestation_module_tcb_date;          /*   782     8 */ /* Quoting Enclave; formerly qe_tcb_date */
        char                       attestation_module_tcb_status[TCB_STATUS_LEN]; /*   790    32 */ /* Quoting Enclave; formerly qe_tcb_status */
        time_t                     tdx_module_tcb_date;  /*   822     8 */
        char                       tdx_module_tcb_status[TCB_STATUS_EX_LEN];      /*   830    40 */
        time_t                     platform_tcb_date_current;            /*   870     8 */
        char                       platform_tcb_status_current[TCB_STATUS_EX_LEN]; /*   878    40 */ /* Platform only */
        time_t                     tdx_module_tcb_date_current;          /*   918     8 */
        char                       tdx_module_tcb_status_current[TCB_STATUS_EX_LEN]; /*   926    40 */
        time_t                     tcb_date_current;                     /*   966     8 */ /* min(platform_tcb_date_current, attestation_module_tcb_date, tdx_module_tcb_date_current) */
        char                       tcb_status[TCB_STATUS_EX_LEN];        /*   974    40 */ /* Combined, as the verification result; no _current counterpart, see above */
                                                         /* size: 1014 */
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
 * @return SGX_QL_SUCCESS, SGX_QL_ERROR_INVALID_PARAMETER, or the error from
 *         verifying the quote or rendering the result.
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
