/**
 * @file mcp_host_validator.h
 * @brief Host header validation (DNS rebinding protection) for the HTTP transports
 */

#ifndef MCP_HOST_VALIDATOR_H
#define MCP_HOST_VALIDATOR_H

#include <string>
#include <vector>

namespace mcp {

/**
 * @brief Match "name[:port]" against a pattern, case-insensitive.
 *
 * "name:*" matches the name with any port or without a port, "*" matches
 * everything, any other pattern must match exactly.
 */
bool matches_port_pattern(const std::string& value, const std::string& pattern);

/**
 * @brief Check whether a bind address is a loopback host (localhost, 127.0.0.1, ::1).
 */
bool is_loopback_host(const std::string& host);

/**
 * @class host_validator
 * @brief Validates the Host header against allowed "name:port" patterns.
 *
 * After DNS rebinding the attacker's page is same-origin with the server and
 * GET requests carry no Origin header, so only the Host header reveals it.
 */
class host_validator {
public:
    /**
     * @param allowed_hosts "name:port" or "name:*" entries, "*" = any, empty = none
     */
    explicit host_validator(std::vector<std::string> allowed_hosts);

    /**
     * @brief Check a Host header value.
     */
    bool is_allowed(const std::string& host_header) const;

    /**
     * @brief Host names a loopback-bound server is reachable under on the given port.
     */
    static std::vector<std::string> loopback_hosts(int port);

private:
    std::vector<std::string> allowed_hosts_;
};

} // namespace mcp

#endif // MCP_HOST_VALIDATOR_H
