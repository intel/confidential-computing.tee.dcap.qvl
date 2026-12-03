/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "SgxEcdsaAttestation/AttestationParsers.h"

namespace intel { namespace sgx { namespace dcap { namespace parser { namespace json {
    TdxModuleTcb::TdxModuleTcb(uint16_t isvSvn) : _isvsvn(isvSvn) {}

    uint16_t TdxModuleTcb::getIsvSvn() const {
        return _isvsvn;
    }

    TdxModuleTcbLevel::TdxModuleTcbLevel(const TdxModuleTcb& tcb, const std::time_t& tcbDate,
                                         const std::string& tcbStatus, const std::vector<std::string>& advisoryIDs)
        : _tcb(tcb), _tcbDate(tcbDate), _tcbStatus(tcbStatus), _advisoryIDs(advisoryIDs) {}

    bool TdxModuleTcbLevel::operator>(const TdxModuleTcbLevel& other) const {
        return _tcb.getIsvSvn() > other._tcb.getIsvSvn();
    }

    const TdxModuleTcb& TdxModuleTcbLevel::getTcb() const {
        return _tcb;
    }

    const std::time_t& TdxModuleTcbLevel::getTcbDate() const {
        return _tcbDate;
    }

    const std::string& TdxModuleTcbLevel::getStatus() const {
        return _tcbStatus;
    }

    const std::vector<std::string>& TdxModuleTcbLevel::getAdvisoryIDs() const {
        return _advisoryIDs;
    }

    TdxModuleIdentity::TdxModuleIdentity(const std::string& id, const std::vector<uint8_t>& mrsigner,
                                         const std::vector<uint8_t>& attributes, const std::vector<uint8_t>& attributesMask,
                                         const std::set<TdxModuleTcbLevel, std::greater<TdxModuleTcbLevel>>& tcbLevels)
        : _id(id), _mrsigner(mrsigner), _attributes(attributes), _attributesMask(attributesMask), _tcbLevels(tcbLevels) {}

    std::string TdxModuleIdentity::getId() const {
        return _id;
    }

    const std::vector<uint8_t>& TdxModuleIdentity::getMrSigner() const {
        return _mrsigner;
    }

    const std::vector<uint8_t>& TdxModuleIdentity::getAttributes() const {
        return _attributes;
    }

    const std::vector<uint8_t>& TdxModuleIdentity::getAttributesMask() const {
        return _attributesMask;
    }

    const std::set<TdxModuleTcbLevel, std::greater<TdxModuleTcbLevel>>& TdxModuleIdentity::getTcbLevels() const {
        return _tcbLevels;
    }
}}}}} // namespace intel::sgx::dcap::parser::json
