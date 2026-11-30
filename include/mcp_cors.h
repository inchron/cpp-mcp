/**
 * @file mcp_cors.h
 * @brief CORS processing (WHATWG Fetch "CORS protocol") for the HTTP transports
 */

#ifndef MCP_CORS_H
#define MCP_CORS_H

#include "httplib.h"

#include <optional>
#include <string>
#include <vector>

namespace mcp {

/**
 * @struct cors_policy
 * @brief CORS rules applied to every HTTP request of the server.
 *
 * Origins are compared as serialized origins (scheme://host[:port],
 * case-insensitive, trailing slash ignored); "scheme://host:*" matches any
 * port. "*" in allowed_origins, allowed_methods or allowed_headers allows
 * any value.
 */
struct cors_policy {
    /** Disable to skip all CORS processing */
    bool enabled{ true };

    /**
     * Allowed origins; "*" = any, empty = no cross-origin access.
     * Unset: mcp::server uses http://localhost:*, http://127.0.0.1:* and
     * http://[::1]:* when bound to a loopback host, otherwise "*".
     */
    std::optional<std::vector<std::string>> allowed_origins{};

    /** Methods allowed for cross-origin requests; "*" = any */
    std::vector<std::string> allowed_methods{ "GET", "POST", "DELETE" };

    /** Request headers allowed for cross-origin requests (case-insensitive); "*" = any */
    std::vector<std::string> allowed_headers{
        "Content-Type", "Accept", "Authorization",
        "Mcp-Session-Id", "MCP-Protocol-Version", "Last-Event-ID" };

    /** Response headers readable by browser scripts */
    std::vector<std::string> exposed_headers{ "Mcp-Session-Id", "MCP-Protocol-Version" };

    /** Send Access-Control-Allow-Credentials; must not be combined with origin "*" */
    bool allow_credentials{ false };

    /** Preflight cache duration in seconds (0 = header omitted) */
    int max_age_seconds{ 600 };

    /**
     * Answer invalid CORS requests (disallowed origin, method or header) with 403.
     * If false they are processed without CORS headers and the browser blocks them.
     */
    bool reject_invalid_requests{ true };
};

/**
 * @class cors_handler
 * @brief Applies a cors_policy; call it from httplib's pre/post routing hooks.
 */
class cors_handler {
public:
    /**
     * @brief Construct the handler; unset allowed_origins are treated as "*".
     * @throws std::invalid_argument if credentials are combined with origin "*"
     */
    explicit cors_handler(cors_policy policy);

    /**
     * @brief Answer preflight requests and reject disallowed origins.
     * @return Handled if the response is complete, Unhandled to continue routing
     */
    httplib::Server::HandlerResponse on_pre_routing(const httplib::Request& req,
                                                    httplib::Response& res) const;

    /**
     * @brief Add CORS headers to actual (non-preflight) responses.
     */
    void on_post_routing(const httplib::Request& req, httplib::Response& res) const;

    /**
     * @brief Check an Origin header value against the policy.
     */
    bool is_origin_allowed(const std::string& origin) const;

private:
    static bool is_preflight(const httplib::Request& req);
    bool allows_any_origin() const;
    bool is_method_allowed(const std::string& method) const;
    std::optional<std::string> allowed_request_headers(const std::string& requested) const;
    void set_origin_headers(const std::string& origin, httplib::Response& res) const;
    void reject(httplib::Response& res) const;
    void handle_preflight(const httplib::Request& req, httplib::Response& res) const;

    cors_policy policy_;
};

} // namespace mcp

#endif // MCP_CORS_H
