/**
 * @file mcp_host_validator.cpp
 * @brief Implementation of the Host header validation
 */

#include "mcp_host_validator.h"

#include <algorithm>
#include <cctype>
#include <utility>

namespace mcp {

namespace {

const std::string port_wildcard = ":*";

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

bool is_port(const std::string& s) {
    return !s.empty() && std::all_of(s.begin(), s.end(),
                                     [](unsigned char c) { return std::isdigit(c) != 0; });
}

bool ends_with(const std::string& s, const std::string& suffix) {
    return s.size() > suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

} // namespace

bool matches_port_pattern(const std::string& value, const std::string& pattern) {
    const auto v = to_lower(value);
    const auto p = to_lower(pattern);
    if (p == "*") {
        return true;
    }
    if (!ends_with(p, port_wildcard)) {
        return v == p;
    }
    const auto base = p.substr(0, p.size() - port_wildcard.size());
    if (v == base) {
        return true;
    }
    return v.size() > base.size() + 1 && v.compare(0, base.size() + 1, base + ":") == 0
        && is_port(v.substr(base.size() + 1));
}

bool is_loopback_host(const std::string& host) {
    const auto h = to_lower(host);
    return h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]";
}

host_validator::host_validator(std::vector<std::string> allowed_hosts)
    : allowed_hosts_(std::move(allowed_hosts)) {
}

bool host_validator::is_allowed(const std::string& host_header) const {
    return std::any_of(allowed_hosts_.begin(), allowed_hosts_.end(),
                       [&](const std::string& pattern) {
                           return pattern == "*"
                               || (!host_header.empty() && matches_port_pattern(host_header, pattern));
                       });
}

std::vector<std::string> host_validator::loopback_hosts(int port) {
    std::vector<std::string> hosts;
    for (const std::string name : { "localhost", "127.0.0.1", "[::1]" }) {
        hosts.push_back(name + ":" + std::to_string(port));
        if (port == 80 || port == 443) {
            hosts.push_back(name);  // clients omit the default port
        }
    }
    return hosts;
}

} // namespace mcp
