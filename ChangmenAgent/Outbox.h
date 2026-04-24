#pragma once

#include <deque>
#include <string>
#include <vector>

namespace changmen {

struct Outbox {
    static std::wstring DefaultPath();

    explicit Outbox(std::wstring path);

    /// Append NDJSON lines (one JSON object per line).
    void AppendLines(const std::vector<std::string>& lines);

    /// Load all lines from disk into `out` (oldest first). File truncated after successful read if `truncate` true.
    void LoadInto(std::deque<std::string>& out, bool truncate);

private:
    std::wstring path_;
};

} // namespace changmen
