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

#include "MapModelToFmspc.h"
#include <stddef.h>
#include <Utils/Logger.h>
#include <OpensslHelpers/Bytes.h>
#include <algorithm>
#include <cstring>
#include <string>
#include <unordered_map>

namespace intel { namespace sgx { namespace dcap
{
    // Format: { ModelString, FMSPC (hex string)}
    // Mapping table for production 5th and 6th generation platforms
    static const std::unordered_map<std::string, const char*> MODEL_FMSPC_TABLE_PROD = {
        { "00C06FX00000", "B0C06F000000" },
        { "00C06FX10000", "B0C06F000000" },
        { "00C06FX20000", "B0C06F000000" },
        { "00C06FX70000", "B0C06F000000" },
        { "00A06EX40000", "00A06E050000" },
        { "00A06DX00000", "00A06D080000" },
        { "00A06DX10000", "00A06D080000" },
        { "00A06DX20000", "00A06D080000" },
        { "00A06DX30000", "00A06D080000" },
        { "00A06DX40000", "00A06D080000" },
        { "00A06DX70000", "00A06D080000" }
    };

    // Mapping table for preprod 5th and 6th generation platforms
    static const std::unordered_map<std::string, const char*> MODEL_FMSPC_TABLE_PRE = {
        { "00806FX00000", "10806F070000" },
        { "00806FX10000", "10806F070000" },
        { "00806FX20000", "10806F070000" },
        { "00C06FX00000", "00C06F000000" },
        { "00C06FX10000", "00C06F000000" },
        { "00C06FX20000", "00C06F000000" },
        { "00C06FX70000", "00C06F000000" },
        { "00A06EX00000", "10A06E040000" },
        { "00A06EX40000", "10A06E040000" },
        { "00A06EX70000", "10A06E040000" },
        { "00A06DX00000", "00A06D070000" },
        { "00A06DX10000", "00A06D070000" },
        { "00A06DX20000", "00A06D070000" },
        { "00A06DX40000", "00A06D070000" },
        { "00A06DX70000", "00A06D070000" }
    };

    Status mapModelToFmspc(const char* model, ll_qvl_attestation_env_t environment, char fmspc[FMSPC_SIZE])
    {
#define STEPPING_VALUE_POSITION 6

        // Validate input parameters
        if (!model || !fmspc) {
            LOG_ERROR("Model or FMSPC was not provided");
            return STATUS_INVALID_PARAM;
        }

        if (environment != LL_QVL_ATT_ENV_LIV &&
            environment != LL_QVL_ATT_ENV_SBX &&
            environment != LL_QVL_ATT_ENV_VAL) {
            LOG_ERROR("Invalid attestation environment");
            return STATUS_INVALID_PARAM;
        }

        // Normalize model string to uppercase for comparison
        std::string modelStr(model);
        std::transform(modelStr.begin(), modelStr.end(), modelStr.begin(), ::toupper);

        // Stepping value marked by 'X' in MODEL_FMSPC_TABLE should be ignored during the search
        // by putting 'X' in provided model string on STEPPING_VALUE_POSITION position
        if (STEPPING_VALUE_POSITION != std::string::npos && STEPPING_VALUE_POSITION < modelStr.size()) {
            modelStr[STEPPING_VALUE_POSITION] = 'X';
        }

        // Search the conversion table
        const auto& table = (environment == LL_QVL_ATT_ENV_SBX) ? MODEL_FMSPC_TABLE_PRE : MODEL_FMSPC_TABLE_PROD;
        const auto it = table.find(modelStr);
        if (it == table.end()) {
            LOG_ERROR("Model to FMSPC mapping does not exist");
            return STATUS_MISSING_PARAMETERS;
        }

        // Convert hex string to binary bytes
        const auto bytes = hexStringToBytes(it->second);
        if (bytes.size() != FMSPC_SIZE) {
            LOG_ERROR("Incorrect FMSPC");
            return STATUS_INVALID_PARAM;
        }
        std::memcpy(fmspc, bytes.data(), FMSPC_SIZE);
        return STATUS_OK;
    }
}}} // namespace intel { namespace sgx { namespace dcap {
