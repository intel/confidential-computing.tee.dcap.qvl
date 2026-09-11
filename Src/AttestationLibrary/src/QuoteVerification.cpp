/*
 * Copyright (C) 2011-2026 Intel Corporation. All rights reserved.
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


#include <string>
#include <memory>
#include <algorithm>
#include <openssl/provider.h>

#include "PckParser/CrlStore.h"
#include "CertVerification/CertificateChain.h"
#include "QuoteVerification/Quote.h"
#include "QuoteVerification/QuoteConstants.h"
#include "QuoteVerification/QuoteParsers.h"

#include "Verifiers/PckCertVerifier.h"
#include "Verifiers/PckCrlVerifier.h"
#include "Verifiers/TCBInfoVerifier.h"
#include "Verifiers/EnclaveIdentityVerifier.h"
#include "Verifiers/EnclaveReportVerifier.h"
#include "Verifiers/QuoteVerifier.h"
#include "Utils/TimeUtils.h"
#include "Utils/SafeMemcpy.h"

#include <SgxEcdsaAttestation/QuoteVerification.h>
#include <Version/Version.h>
#include <Utils/Logger.h>
#include "Utils/MapModelToFmspc.h"
#include "Verifiers/Checks/EvaluateTcb.h"

// On Windows in one of headers STATUS_INVALID_PARAMETER macro is defined and it conflicts with our status name so undef it.
#undef STATUS_INVALID_PARAMETER

static constexpr size_t EXPECTED_CERTIFICATE_COUNT_IN_PCK_CHAIN = 3;
static constexpr size_t EXPECTED_CERTIFICATE_COUNT_IN_TCB_CHAIN = 2;

using namespace intel::sgx;
using namespace intel::sgx::dcap::parser::json;

const char* sgxAttestationGetVersion()
{
    const auto fipsProviderName = std::string("fips");
    static char ver[32];
    snprintf(ver, sizeof(ver), "%s", VERSION);
    if (OSSL_PROVIDER_available(nullptr, fipsProviderName.c_str())) {
        snprintf(ver + strlen(ver), sizeof(ver) - strlen(ver), "+%s", fipsProviderName.c_str());
    }
    return ver;
}

void sgxEnclaveAttestationGetVersion(char *version, size_t len)
{
    auto ver = std::string(sgxAttestationGetVersion());
    size_t strln = ver.length();
    if (strln > len)
    {
        safeMemcpy(version, ver.c_str(), len);
        return;
    }
    safeMemcpy(version, ver.c_str(), strln);
}

Status sgxAttestationVerifyPCKCertificate(const char *pemCertChain, const char * const crls[], const char *pemRootCaCertificate, const time_t* expirationDate)
{
    time_t currentTime;
    try
    {
        currentTime = dcap::getCurrentTime(expirationDate);
    }
    catch (const std::runtime_error&)
    {
        LOG_ERROR("Can't get current time or it was not provided");
        return STATUS_INVALID_PARAMETER;
    }

    if(!pemCertChain ||
        !pemRootCaCertificate ||
        !crls ||
        !crls[0] ||
        !crls[1])
    {
        LOG_ERROR("pemCertChain, pemRootCaCertificate, CRLs (RootCaCrl, IntermediateCaCrl) was not provided");
        return STATUS_UNSUPPORTED_CERT_FORMAT;
    }

    dcap::CertificateChain chain;
    const auto status = chain.parse(pemCertChain);

    if(status != STATUS_OK)
    {
        LOG_ERROR("PCK Cert Chain parse error: {}", status);
        return status;
    }

    if(chain.length() != EXPECTED_CERTIFICATE_COUNT_IN_PCK_CHAIN)
    {
        LOG_ERROR("PCK chain length is not correct. Expected: {}, actual: {}, cert chain: {}",
                  EXPECTED_CERTIFICATE_COUNT_IN_PCK_CHAIN, chain.length(), pemCertChain);
        return STATUS_UNSUPPORTED_CERT_FORMAT;
    }

    dcap::pckparser::CrlStore rootCaCrl, intermediateCrl;
    if(!rootCaCrl.parse(crls[0]))
    {
        LOG_ERROR("rootCaCrl parsing failed. RootCaCrl: {}", crls[0]);
        return STATUS_SGX_CRL_UNSUPPORTED_FORMAT;
    }

    if(!intermediateCrl.parse(crls[1]))
    {
        LOG_ERROR("IntermediateCaCrl parsing failed. IntermediateCaCrl: {}", crls[1]);
        return STATUS_SGX_CRL_UNSUPPORTED_FORMAT;
    }

    try
    {
        auto rootCa = dcap::parser::x509::Certificate::parse(pemRootCaCertificate);
        return dcap::PckCertVerifier{}.verify(chain, rootCaCrl, intermediateCrl, rootCa, currentTime);
    }
    catch (const dcap::parser::InvalidExtensionException &ex)
    {
        LOG_ERROR("Trusted RootCA parsing failed because of invalid extensions: {}", ex.what());
        return STATUS_TRUSTED_ROOT_CA_UNSUPPORTED_FORMAT;
    }
    catch (const dcap::parser::FormatException& ex)
    {
        LOG_ERROR("Trusted RootCA parsing failed: {}", ex.what());
        return STATUS_TRUSTED_ROOT_CA_UNSUPPORTED_FORMAT;
    }
}

// Deprecated
Status sgxAttestationVerifyPCKRevocationList(const char* crl, const char *pemCACertChain, const char *pemTrustedRootCaCert)
{
    if(!crl || !pemCACertChain || !pemTrustedRootCaCert)
    {
        return STATUS_SGX_CRL_UNSUPPORTED_FORMAT;
    }

    dcap::pckparser::CrlStore x509Crl;
    if(!x509Crl.parse(crl))
    {
        return STATUS_SGX_CRL_UNSUPPORTED_FORMAT;
    }

    dcap::CertificateChain chain;
    const auto status = chain.parse(pemCACertChain);
    if (status != STATUS_OK)
    {
        return STATUS_SGX_CA_CERT_UNSUPPORTED_FORMAT;
    }

    try
    {
        auto trustedRootCACert = dcap::parser::x509::Certificate::parse(pemTrustedRootCaCert);
        return dcap::PckCrlVerifier{}.verify(x509Crl, chain, trustedRootCACert);
    }
    catch (const dcap::parser::FormatException&)
    {
        return STATUS_TRUSTED_ROOT_CA_UNSUPPORTED_FORMAT;
    }
    catch (const dcap::parser::InvalidExtensionException&)
    {
        return STATUS_TRUSTED_ROOT_CA_UNSUPPORTED_FORMAT;
    }
}

Status sgxAttestationVerifyTCBInfo(const char *tcbInfo, const char *pemCertChain, const char *stringRootCaCrl,
        const char *pemRootCaCertificate, const time_t* expirationDate)
{
    /// 4.1.2.7.1
    time_t currentTime;
    try
    {
        currentTime = dcap::getCurrentTime(expirationDate);
    }
    catch (const std::runtime_error&)
    {
        LOG_ERROR("Can't get current time or it was not provided");
        return STATUS_INVALID_PARAMETER;
    }

    if(!tcbInfo ||
       !pemCertChain ||
       !stringRootCaCrl ||
       !pemRootCaCertificate)
    {
        LOG_ERROR("TcbInfo, pemCertChain, stringRootCaCrl, pemRootCaCertificate was not provided");
        return STATUS_UNSUPPORTED_CERT_FORMAT;
    }

    /// 4.1.2.7.2 && 4.1.2.7.3
    dcap::parser::json::TcbInfo tcbInfoJson;
    try
    {
        tcbInfoJson = dcap::parser::json::TcbInfo::parse(tcbInfo);
    }
    catch (const dcap::parser::FormatException& ex)
    {
        LOG_ERROR("TcbInfo format error: {}, tcbInfo: {}", ex.what(), tcbInfo);
        return STATUS_SGX_TCB_INFO_UNSUPPORTED_FORMAT;
    }
    catch (const dcap::parser::InvalidExtensionException& ex)
    {
        LOG_ERROR("TcbInfo invalid extension error: {}, tcbInfo: {}", ex.what(), tcbInfo);
        return STATUS_SGX_TCB_INFO_INVALID;
    }

    dcap::CertificateChain chain;
    const auto status = chain.parse(pemCertChain);
    if (status != STATUS_OK)
    {
        LOG_ERROR("TCBInfo Signing chain parse error: {}", status);
        return status;
    }

    if(chain.length() != EXPECTED_CERTIFICATE_COUNT_IN_TCB_CHAIN)
    {
        LOG_ERROR("TCBInfo Signing chain length is not correct. Expected: {}, actual: {}, cert chain: {}",
                  EXPECTED_CERTIFICATE_COUNT_IN_TCB_CHAIN, chain.length(), pemCertChain);
        return STATUS_UNSUPPORTED_CERT_FORMAT;
    }

    dcap::pckparser::CrlStore rootCaCrl;
    if(!rootCaCrl.parse(stringRootCaCrl))
    {
        LOG_ERROR("RootCA CRL parsing failed. CRL: {}", stringRootCaCrl);
        return STATUS_SGX_CRL_UNSUPPORTED_FORMAT;
    }

    try
    {
        auto trustedRootCa = dcap::parser::x509::Certificate::parse(pemRootCaCertificate);
        return dcap::TCBInfoVerifier{}.verify(tcbInfoJson, chain, rootCaCrl, trustedRootCa, currentTime);
    }
    catch (const dcap::parser::FormatException& ex)
    {
        LOG_ERROR("Trusted RootCA parsing failed: {}", ex.what());
        return STATUS_UNSUPPORTED_CERT_FORMAT;
    }
    catch (const dcap::parser::InvalidExtensionException& ex)
    {
        LOG_ERROR("Trusted RootCA parsing failed: {}", ex.what());
        return STATUS_SGX_ROOT_CA_INVALID_EXTENSIONS;
    }
}

Status sgxAttestationVerifyEnclaveIdentity(const char *enclaveIdentityString, const char *pemCertChain, const char *stringRootCaCrl,
        const char *pemRootCaCertificate, const time_t* expirationDate)
{
    time_t currentTime;
    try
    {
        currentTime = dcap::getCurrentTime(expirationDate);
    }
    catch (const std::runtime_error&)
    {
        LOG_ERROR("Can't get current time or it was not provided");
        return STATUS_INVALID_PARAMETER;
    }

    if(!enclaveIdentityString ||
       !pemCertChain ||
       !stringRootCaCrl ||
       !pemRootCaCertificate)
    {
        LOG_ERROR("enclaveIdentityString, pemCertChain, stringRootCaCrl, pemRootCaCertificate was not provided");
        return STATUS_UNSUPPORTED_CERT_FORMAT;
    }

    std::unique_ptr<EnclaveIdentity> enclaveIdentity;
    try {
        enclaveIdentity = std::unique_ptr<EnclaveIdentity>(new EnclaveIdentity(EnclaveIdentity::parse(enclaveIdentityString)));
    }
    catch (const dcap::parser::FormatException& ex)
    {
        LOG_ERROR("Enclave Identity format error: {}", ex.what());
        return STATUS_SGX_ENCLAVE_IDENTITY_UNSUPPORTED_FORMAT;
    }
    catch (const dcap::parser::InvalidExtensionException& ex)
    {
        LOG_ERROR("Enclave Identity invalid extension error: {}", ex.what());
        return STATUS_SGX_ENCLAVE_IDENTITY_INVALID;
    }
    catch (const dcap::parser::InvalidVersionException& ex)
    {
        LOG_ERROR("Enclave identity invalid version error: {}", ex.what());
        return STATUS_SGX_ENCLAVE_IDENTITY_UNSUPPORTED_VERSION;
    }

    dcap::CertificateChain chain;
    const auto status = chain.parse(pemCertChain);
    if(status != STATUS_OK)
    {
        LOG_ERROR("TCBInfo Signing chain parse error: {}", status);
        return status;
    }

    if(chain.length() != EXPECTED_CERTIFICATE_COUNT_IN_TCB_CHAIN)
    {
        LOG_ERROR("TCBInfo Signing chain length is not correct. Expected: {}, actual: {}, cert chain: {}",
                  EXPECTED_CERTIFICATE_COUNT_IN_TCB_CHAIN, chain.length(), pemCertChain);
        return STATUS_UNSUPPORTED_CERT_FORMAT;
    }

    dcap::pckparser::CrlStore rootCaCrl;
    if(!rootCaCrl.parse(stringRootCaCrl))
    {
        LOG_ERROR("RootCA CRL parsing failed. CRL: {}", stringRootCaCrl);
        return STATUS_SGX_CRL_UNSUPPORTED_FORMAT;
    }

    try
    {
        auto trustedRootCa = dcap::parser::x509::Certificate::parse(pemRootCaCertificate);
        return dcap::EnclaveIdentityVerifier{}.verify(*enclaveIdentity, chain, rootCaCrl, trustedRootCa, currentTime);
    }
    catch (const dcap::parser::FormatException& ex)
    {
        LOG_ERROR("Trusted RootCA parsing failed: {}", ex.what());
        return STATUS_UNSUPPORTED_CERT_FORMAT;
    }
    catch (const dcap::parser::InvalidExtensionException& ex)
    {
        LOG_ERROR("Trusted RootCA parsing failed: {}", ex.what());
        return STATUS_SGX_ROOT_CA_INVALID_EXTENSIONS;
    }
}

Status sgxAttestationVerifyQuote(const uint8_t* rawQuote, uint32_t quoteSize, const char *pemPckCertificate,
                                 const char* pckCrl, const char* tcbInfoJson, const char* qeIdentityJson)
{
    return sgxAttestationVerifyQuoteEx(rawQuote, quoteSize, pemPckCertificate, pckCrl, tcbInfoJson, qeIdentityJson, nullptr, 0);
}

Status sgxAttestationVerifyQuoteEx(const uint8_t* rawQuote, uint32_t quoteSize, const char *pemPckCertificate, const char* pckCrl, const char* tcbInfoJson,
                                   const char* qeIdentityJson, uint8_t* verificationCollateralInfo, uint32_t verificationCollateralInfoSize)
{
    /// 4.1.2.5.1
    if(!rawQuote ||
       !pemPckCertificate ||
       !pckCrl ||
       !tcbInfoJson)
    {
        LOG_ERROR("rawQuote, pemPckCertificate, pckCrl, tcbInfoJson was not provided");
        return STATUS_MISSING_PARAMETERS;
    }
   
    // We totally trust user on this, it should be explicitly and clearly
    // mentioned in doc, is there any max quote len other than numeric_limit<uint32_t>::max() ?
    const std::vector<uint8_t> vecQuote(rawQuote, std::next(rawQuote, static_cast<std::ptrdiff_t>(quoteSize)));

    /// 4.1.2.5.2
    if ((verificationCollateralInfo == nullptr && verificationCollateralInfoSize != 0) ||
        (verificationCollateralInfo && verificationCollateralInfoSize < ::constants::VERIFICATION_COLLATERAL_INFO_SIZE_BYTE_LEN))
    {
        return STATUS_INVALID_PARAMETER;
    }

    /// 4.1.2.5.3
    dcap::Quote quote;
    if(!quote.parse(vecQuote) || !quote.validate())
    {
        LOG_ERROR("Quote format verification failure");
        return Status::STATUS_UNSUPPORTED_QUOTE_FORMAT;
    }

    /// 4.1.2.5.6
    dcap::pckparser::CrlStore pckCrlStore;
    if(!pckCrlStore.parse(pckCrl))
    {
        LOG_ERROR("PCK Revocation list is invalid. pckCrl: {}", pckCrl);
        return STATUS_UNSUPPORTED_PCK_RL_FORMAT;
    }

    /// 4.1.2.5.9
    dcap::parser::json::TcbInfo tcbInfo;
    try
    {
        tcbInfo = dcap::parser::json::TcbInfo::parse(tcbInfoJson);
    }
    catch (const dcap::parser::FormatException& ex)
    {
        LOG_ERROR("TcbInfo format error: {}", ex.what());
        return STATUS_UNSUPPORTED_TCB_INFO_FORMAT;
    }
    catch (const dcap::parser::InvalidExtensionException& ex)
    {
        LOG_ERROR("TcbInfo invalid extension error: {}", ex.what());
        return STATUS_UNSUPPORTED_TCB_INFO_FORMAT;
    }

    std::unique_ptr<dcap::parser::json::EnclaveIdentity> enclaveIdentity;
    if (qeIdentityJson != nullptr)
    {
        try {
            enclaveIdentity = std::unique_ptr<EnclaveIdentity>(new EnclaveIdentity(EnclaveIdentity::parse(qeIdentityJson)));
        }
        catch (const dcap::parser::FormatException& ex)
        {
            LOG_ERROR("Enclave Identity format error: {}", ex.what());
            return STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT;
        }
        catch (const dcap::parser::InvalidExtensionException& ex)
        {
            LOG_ERROR("Enclave Identity invalid extension error: {}", ex.what());
            return STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT;
        }
        catch (const dcap::parser::InvalidVersionException& ex)
        {
            LOG_ERROR("Enclave identity invalid version error: {}", ex.what());
            return STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT;
        }
    }

    try
    {
        auto pckCert = dcap::parser::x509::PckCertificate::parse(pemPckCertificate);
        auto verCollInfoDataObj = dcap::VerificationCollateralInfo();
        const auto status = dcap::QuoteVerifier{}.verify(quote, pckCert, pckCrlStore, tcbInfo, enclaveIdentity.get(), dcap::EnclaveReportVerifier(), verCollInfoDataObj);

        /// 4.1.2.5.19
        if(verificationCollateralInfo && verCollInfoDataObj.isFilled())
        {
            std::vector<uint8_t> verCollInfoVec = verCollInfoDataObj.aggregateDataAndParseToVec();
            std::memcpy(verificationCollateralInfo, verCollInfoVec.data(),
                        std::min({static_cast<size_t>(verificationCollateralInfoSize),
                                  verCollInfoVec.size(),
                                  static_cast<size_t>(::constants::VERIFICATION_COLLATERAL_INFO_SIZE_BYTE_LEN)}));
        }

        return status;
    }
    catch (const dcap::parser::FormatException& ex) /// 4.1.2.5.4
    {
        LOG_ERROR("PCK Certificate format error: {}", ex.what());
        return STATUS_UNSUPPORTED_PCK_CERT_FORMAT;
    }
    catch (const dcap::parser::InvalidExtensionException& ex) /// 4.1.2.5.5
    {
        LOG_ERROR("PCK Certificate invalid extension error: {}", ex.what());
        return STATUS_INVALID_PCK_CERT;
    }
    catch (const dcap::VerCollInfoSizeException& ex)
    {
        LOG_ERROR("VerificationCollateralInfo structure size error: {}", ex.what());
        return STATUS_INVALID_PARAMETER;
    }
}

Status sgxAttestationVerifyEnclaveReport(const uint8_t* enclaveReport, const char* enclaveIdentity)
{
    if(!enclaveReport || !enclaveIdentity)
    {
        LOG_ERROR("enclaveReport, enclaveIdentity was not provided");
        return STATUS_SGX_ENCLAVE_REPORT_UNSUPPORTED_FORMAT;
    }

    /// 4.1.2.9.1
    const std::vector<uint8_t> vecEnclaveReport(enclaveReport, enclaveReport + dcap::constants::ENCLAVE_REPORT_BYTE_LEN);
    dcap::EnclaveReport eReport{};
    auto from = vecEnclaveReport.cbegin();
    auto end = vecEnclaveReport.cend();
    if (!dcap::copyAndAdvance(eReport,
                                     from,
                                     dcap::constants::ENCLAVE_REPORT_BYTE_LEN,
                                     end))
    {
        LOG_ERROR("Enclave Report parsing as binary data representation failure");
        return STATUS_SGX_ENCLAVE_REPORT_UNSUPPORTED_FORMAT;
    }

    if(from != end)
    {
        LOG_ERROR("Enclave Report parsing as binary data representation failure. EnclaveReport could not be iterated through {} bytes", end - from);
        return STATUS_SGX_ENCLAVE_REPORT_UNSUPPORTED_FORMAT;
    }

    /// 4.1.2.9.2
    std::unique_ptr<EnclaveIdentity> enclaveIdentityParsed;
    try
    {
        enclaveIdentityParsed = std::unique_ptr<EnclaveIdentity>(new EnclaveIdentity(EnclaveIdentity::parse(enclaveIdentity)));
    }
    catch (const dcap::parser::FormatException& ex)
    {
        LOG_ERROR("Enclave Identity format error: {}", ex.what());
        return STATUS_SGX_ENCLAVE_IDENTITY_UNSUPPORTED_FORMAT;
    }
    catch (const dcap::parser::InvalidExtensionException& ex)
    {
        LOG_ERROR("Enclave Identity invalid extension error: {}", ex.what());
        return STATUS_SGX_ENCLAVE_IDENTITY_INVALID;
    }
    catch (const dcap::parser::InvalidVersionException& ex)
    {
        LOG_ERROR("Enclave identity invalid version error: {}", ex.what());
        return STATUS_SGX_ENCLAVE_IDENTITY_UNSUPPORTED_VERSION;
    }

    return dcap::EnclaveReportVerifier{}.verify(enclaveIdentityParsed.get(), eReport);
}

Status sgxAttestationGetQECertificationDataSize(
        const uint8_t *rawQuote,
        uint32_t quoteSize,
        uint32_t *qeCertificationDataSize)
{
    if(!rawQuote ||
       !qeCertificationDataSize)
    {
        LOG_ERROR("Quote or output pointer for size was not provided.");
        return STATUS_MISSING_PARAMETERS;
    }

    // We totally trust user on this, it should be explicitly and clearly
    // mentioned in doc, is there any max quote len other than numeric_limit<uint32_t>::max() ?
    const std::vector<uint8_t> vecQuote(rawQuote, std::next(rawQuote, static_cast<std::ptrdiff_t>(quoteSize)));

    dcap::Quote quote;
    if(!quote.parse(vecQuote) || !quote.validate())
    {
        LOG_ERROR("Can't parse or validate quote");
        return Status::STATUS_UNSUPPORTED_QUOTE_FORMAT;
    }

    *qeCertificationDataSize = static_cast<uint32_t>(quote.getCertificationData().parsedDataSize);

    return STATUS_OK;
}

Status sgxAttestationGetQECertificationData(
        const uint8_t *rawQuote,
        uint32_t quoteSize,
        uint32_t qeCertificationDataSize,
        uint8_t *qeCertificationData,
        uint16_t *qeCertificationDataType)
{
    if(!rawQuote ||
       !qeCertificationData||
       !qeCertificationDataType)
    {
        LOG_ERROR("Quote, certifation data or certification date type was not provided");
        return STATUS_MISSING_PARAMETERS;
    }

    // We totally trust user on this, it should be explicitly and clearly
    // mentioned in doc, is there any max quote len other than numeric_limit<uint32_t>::max() ?
    const std::vector<uint8_t> vecQuote(rawQuote, std::next(rawQuote, static_cast<std::ptrdiff_t>(quoteSize)));

    dcap::Quote quote;

    if(!quote.parse(vecQuote) || !quote.validate())
    {
        LOG_ERROR("Can't parse or validate quote");
        return STATUS_UNSUPPORTED_QUOTE_FORMAT;
    }

    const auto& quoteCertificationData = quote.getCertificationData();

    if(qeCertificationDataSize != quoteCertificationData.parsedDataSize)
    {
        LOG_ERROR("Provided certification data size doesn't match one in quote");
        return STATUS_INVALID_QE_CERTIFICATION_DATA_SIZE;
    }

    *qeCertificationDataType = quoteCertificationData.type;

    // buffer pointed to by 'qeCertificationData' must be at least 'qeCertificationDataSize' long
    std::copy(std::begin(quoteCertificationData.data), std::end(quoteCertificationData.data), qeCertificationData);

    return STATUS_OK;
}


void sgxAttestationLoggerSetup(const char *name, const char *consoleLogLevel, const char *fileLogLevel,
                               const char *fileName, const char *pattern)
{
#ifndef SGX_LOGS
    // suppress unused variable warning when building enclave
    (void)name;
    (void)consoleLogLevel;
    (void)fileLogLevel;
    (void)fileName;
    (void)pattern;
#endif
#ifdef SGX_LOGS
    logger::init(name, consoleLogLevel, fileLogLevel, fileName, pattern);
#endif
}

void sgxAttestationLoggerSetCustomField(const char *key, const char *value)
{
#ifndef SGX_LOGS
    // suppress unused variable warning when building enclave
    (void)key;
    (void)value;
#endif
#ifdef SGX_LOGS
    logger::setCustomField(key, value);
#endif
}

/**
 * @brief Maps a Model String to FMSPC value.
 *
 * Looks up the provided model string in the conversion table and returns
 * the corresponding FMSPC bytes.
 *
 * @param model   Input model string (e.g., "00A06D100000")
 * @param fmspc   Output buffer of size FMSPC_SIZE bytes to receive the FMSPC
 * @return STATUS_OK on success
 *         STATUS_INVALID_PARAMETER if model or fmspc is null
 *         STATUS_MISSING_PARAMETERS if model string is not in the table
 */
Status mapModelToFmspc(const char* model, char fmspc[FMSPC_SIZE])
{
    return dcap::mapModelToFmspc(model, fmspc);
}

/**
 * @brief Evaluates the TCB status based on the provided TCB components, PCE SVN, QE SVN, TEE TCB SVNs, TCB Info, and optional QE Identity.
 *
 * This function evaluates the TCB status by comparing the provided TCB components against the TCB Info and optional QE Identity.
 *
 * @param tcbComponents      Input vector of TCB components.
 * @param pceSvn             Input PCE SVN value.
 * @param qeSvn              Input QE SVN value.
 * @param teeTcbSvns         Input vector of TEE TCB SVNs.
 * @param tcbInfo            Input TCB Info object.
 * @param qeIdentity         Optional input pointer to QE Identity object (can be nullptr).
 * @param tcbStatus          Output reference to store the evaluated TCB status.
 * @param tcbDate            Output reference to store the date associated with the evaluated TCB status.
 * @param advisoryIds        Output vector to store any advisory IDs related to the evaluated TCB status.
 *
 * @return Status code indicating the result of the evaluation. Possible values include:
 *         - STATUS_OK: Evaluation successful.
 *         - STATUS_INVALID_PARAMETER: One or more input parameters are invalid.
 *         - STATUS_MISSING_PARAMETERS: Required parameters are missing.
 */
Status tdxEvaluateTCB(const uint8_t tcbComponents[TCB_SVNS_SIZE],
                              uint32_t pceSvn,
                              uint16_t qeSvn,
                              const uint8_t teeTcbSvns[TCB_SVNS_SIZE],
                              const char* tcbInfo,
                              const char* qeIdentity,   /* optional, NULL allowed */
                              Status* tcbStatus,
                              time_t* tcbDate,
                              char advisoryIds[MAX_SA_LIST_SIZE] // comma-separated list
)
{
    if (!tcbComponents || !teeTcbSvns || !tcbInfo || !tcbStatus || !tcbDate || !advisoryIds)
    {
        LOG_ERROR("Required parameters were not provided");
        return STATUS_INVALID_PARAMETER;
    }

    dcap::parser::json::TcbInfo parsedTcbInfo;
    std::unique_ptr<EnclaveIdentity> parsedQeIdentity;

    try
    {
        parsedTcbInfo = dcap::parser::json::TcbInfo::parse(tcbInfo);
    }
    catch (const dcap::parser::FormatException& ex)
    {
        LOG_ERROR("TcbInfo format error: {}", ex.what());
        return STATUS_SGX_TCB_INFO_UNSUPPORTED_FORMAT;
    }
    catch (const dcap::parser::InvalidExtensionException& ex)
    {
        LOG_ERROR("TcbInfo invalid extension error: {}", ex.what());
        return STATUS_SGX_TCB_INFO_INVALID;
    }

    if (qeIdentity != nullptr)
    {
        try
        {
            parsedQeIdentity = std::unique_ptr<EnclaveIdentity>(new EnclaveIdentity(EnclaveIdentity::parse(qeIdentity)));
        }
        catch (const dcap::parser::FormatException& ex)
        {
            LOG_ERROR("Enclave Identity format error: {}", ex.what());
            return STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT;
        }
        catch (const dcap::parser::InvalidExtensionException& ex)
        {
            LOG_ERROR("Enclave Identity invalid extension error: {}", ex.what());
            return STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT;
        }
        catch (const dcap::parser::InvalidVersionException& ex)
        {
            LOG_ERROR("Enclave identity invalid version error: {}", ex.what());
            return STATUS_UNSUPPORTED_QE_IDENTITY_FORMAT;
        }
    }

    const std::vector<uint8_t> tcbComponentsVec(tcbComponents, tcbComponents + TCB_SVNS_SIZE);
    const std::vector<uint8_t> teeTcbSvnsVec(teeTcbSvns, teeTcbSvns + TCB_SVNS_SIZE);

    Status internalTcbStatus = STATUS_TCB_NOT_SUPPORTED;
    std::time_t internalTcbDate = 0;
    std::vector<std::string> internalAdvisoryIds;

    const auto result = dcap::tdxEvaluateTCB(tcbComponentsVec,
                                             pceSvn,
                                             qeSvn,
                                             teeTcbSvnsVec,
                                             parsedTcbInfo,
                                             parsedQeIdentity.get(),
                                             internalTcbStatus,
                                             internalTcbDate,
                                             internalAdvisoryIds);
    if (result != STATUS_OK)
    {
        return result;
    }

    *tcbStatus = internalTcbStatus;
    *tcbDate = internalTcbDate;

    std::string advisoryIdsStr;
    for (size_t i = 0; i < internalAdvisoryIds.size(); ++i)
    {
        if (i != 0)
        {
            advisoryIdsStr += ",";
        }
        advisoryIdsStr += internalAdvisoryIds[i];
    }

    if (advisoryIdsStr.size() >= MAX_SA_LIST_SIZE)
    {
        LOG_ERROR("Advisory IDs buffer too small. Required: {}, available: {}",
                  advisoryIdsStr.size() + 1,
                  MAX_SA_LIST_SIZE);
        return STATUS_INVALID_PARAMETER;
    }

    std::fill_n(advisoryIds, MAX_SA_LIST_SIZE, '\0');
    std::copy(advisoryIdsStr.begin(), advisoryIdsStr.end(), advisoryIds);

    return STATUS_OK;
}
