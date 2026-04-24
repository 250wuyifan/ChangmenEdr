#include "CommandParser.h"

#include <regex>
#include <sstream>

namespace changmen {

bool ParseCommandsJson(const std::string& json, int64_t& nextCursor, std::vector<CloudCommand>& out) {
    out.clear();
    const int64_t cursorBefore = nextCursor;

    std::smatch m;
    std::regex reNext("\"nextCursor\"\\s*:\\s*\"([0-9]+)\"");
    if (std::regex_search(json, m, reNext)) {
        try {
            nextCursor = std::stoll(m[1]);
        } catch (...) {
            nextCursor = cursorBefore;
        }
    }

    std::regex reBlock(
        "\\{\\s*\"id\"\\s*:\\s*(\\d+)\\s*,\\s*\"type\"\\s*:\\s*\"([^\"]+)\"\\s*,\\s*\"payload\"\\s*:\\s*\\{([^}]*)\\}\\s*\\}");

    for (std::sregex_iterator it(json.begin(), json.end(), reBlock), end; it != end; ++it) {
        CloudCommand c;
        try {
            c.id = std::stoll((*it)[1]);
        } catch (...) {
            continue;
        }
        c.type = (*it)[2];
        std::string inner = (*it)[3];
        std::smatch um;
        std::regex reUrl("\"policyUrl\"\\s*:\\s*\"([^\"]*)\"");
        if (std::regex_search(inner, um, reUrl)) {
            c.policyUrl = um[1];
        }
        out.push_back(std::move(c));
    }

    return true;
}

} // namespace changmen
