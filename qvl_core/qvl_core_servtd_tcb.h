/*
 * Copyright(c) 2026 Intel Corporation
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/*
 * TCB level matching on a given TEE_TCB_SVN, such as TEE_TCB_SVN2, for the
 * Service TD supplemental data.
 *
 * Mirrors isTdxTcbHigherOrEqual() and getMatchingTcbLevel() in qve_logic.cpp,
 * which always match on the quote's own TEE_TCB_SVN. It is kept out of
 * qve_logic.cpp on purpose: that file is also built into the QvE and the host
 * quote verification library, and leaving it untouched keeps those binaries
 * (and the QvE's MRENCLAVE) unchanged. Include it from Service TD code only.
 */

#ifndef _QVL_CORE_SERVTD_TCB_H_
#define _QVL_CORE_SERVTD_TCB_H_

#include <array>
#include <cstdint>
#include "qve_logic.h"

namespace servtd_tcb {

// Whether the TDX Module has a TDX Module identity in the TCB Info. A module
// with major version 0 (quote v>=4 with teeTcbSvn[1] == 0, i.e. TDX Module 1.0)
// has none: its SVN is matched as part of the platform TCB level.
inline bool hasTdxModuleIdentity(const intel::sgx::dcap::Quote& quote,
                                 const std::array<uint8_t, 16>& teeTcbSvn)
{
    return !(quote.getHeader().version > intel::sgx::dcap::constants::QUOTE_VERSION_3 && teeTcbSvn[1] == 0);
}

inline bool isTdxTcbHigherOrEqual(const intel::sgx::dcap::Quote& quote,
                                  const std::array<uint8_t, 16>& teeTcbSvn,
                                  const json::TcbLevel& tcbLevel)
{
    uint32_t index = 0;
    if (quote.getHeader().version > intel::sgx::dcap::constants::QUOTE_VERSION_3 && teeTcbSvn[1] > 0)
    {
        index = 2;
    }
    for (; index < teeTcbSvn.size(); ++index)
    {
        if (teeTcbSvn[index] < tcbLevel.getTdxTcbComponent(index).getSvn())
        {
            return false;
        }
    }
    return true;
}

inline const json::TcbLevel& getMatchingTcbLevel(const json::TcbInfo* tcbInfo,
                                                 const x509::PckCertificate& pckCert,
                                                 const intel::sgx::dcap::Quote& quote,
                                                 const std::array<uint8_t, 16>& teeTcbSvn)
{
    const auto certPceSvn = pckCert.getTcb().getPceSvn();

    for (const auto& tcb : tcbInfo->getTcbLevels())
    {
        if (isTcbComponentSvnHigherOrEqual(pckCert, tcb) && certPceSvn >= tcb.getPceSvn())
        {
            if (tcbInfo->getVersion() >= 3 &&
                tcbInfo->getId() == parser::json::TcbInfo::TDX_ID &&
                quote.getHeader().teeType == intel::sgx::dcap::constants::TEE_TYPE_TDX)
            {
                if (isTdxTcbHigherOrEqual(quote, teeTcbSvn, tcb))
                {
                    return tcb;
                }
            }
            else
            {
                return tcb;
            }
        }
    }

    throw SGX_QL_TCBINFO_UNSUPPORTED_FORMAT;  // FIXME(pre-existing, as in qve_logic.cpp): throws raw quote3_error_t, not a descendant of std::exception
}

} // namespace servtd_tcb

#endif //_QVL_CORE_SERVTD_TCB_H_
