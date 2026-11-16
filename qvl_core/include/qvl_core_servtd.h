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

/*
 * Public ABI of DCAP's Service TD attestation library (servtd_attest): external
 * callers read it by offset, e.g. MigTD's src/attestation/src/lib.rs and
 * src/policy/src/lib.rs (https://github.com/intel/MigTD).
 * Consider backward-compatibility with existing clients on ANY change.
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
        time_t                     tcb_date;             /*   734     8 */ /* Effective TCB date: min(platform_tcb_date, qe_tcb_date, matched TDX Module identity tcbDate when TEE_TCB_SVN[1] > 0) */
        char                       tcb_status[TCB_STATUS_LEN];           /*   742    32 */
        time_t                     platform_tcb_date;    /*   774     8 */
        time_t                     qe_tcb_date;          /*   782     8 */
        char                       qe_tcb_status[TCB_STATUS_LEN];        /*   790    32 */
                                                         /* size: 822 */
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
