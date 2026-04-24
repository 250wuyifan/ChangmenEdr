#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace changmen {

struct CloudCommand {
    int64_t id = 0;
    std::string type;
    std::string policyUrl;
};

/// Parses `/v1/commands` JSON body (best-effort; ignores malformed fragments).
bool ParseCommandsJson(const std::string& json, int64_t& nextCursor, std::vector<CloudCommand>& out);

} // namespace changmen
