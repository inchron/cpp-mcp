/**
 * @file mcp_cors.cpp
 * @brief Implementation of the CORS handler
 */

#include "mcp_cors.h"
#include "mcp_host_validator.h"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace mcp {

namespace {

const char* const any_value = "*";

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string trim(const std::string& s) {
    const auto first = s.find_first_not_of(" \t");
    if (first == std::string::npos) {
        return "";
    }
    const auto last = s.find_last_not_of(" \t");
    return s.substr(first, last - first + 1);
}

std::string normalize_origin(const std::string& origin) {
    auto result = to_lower(trim(origin));
    if (!result.empty() && result.back() == '/') {
        result.pop_back();
    }
    return result;
}

std::string join(const std::vector<std::string>& items) {
    std::string result;
    for (const auto& item : items) {
        if (!result.empty()) {
            result += ", ";
        }
        result += item;
    }
    return result;
}

bool contains(const std::vector<std::string>& items, const std::string& value) {
    return std::find(items.begin(), items.end(), value) != items.end();
}

bool contains_ignore_case(const std::vector<std::string>& items, const std::string& value) {
    const auto needle = to_lower(value);
    return std::any_of(items.begin(), items.end(),
                       [&](const std::string& item) { return to_lower(item) == needle; });
}

} // namespace

cors_handler::cors_handler(cors_policy policy)
    : policy_(std::move(policy)) {
    if (!policy_.allowed_origins) {
        policy_.allowed_origins = std::vector<std::string>{ any_value };
    }
    if (policy_.allow_credentials && allows_any_origin()) {
        throw std::invalid_argument(
            "cors_policy: allow_credentials cannot be combined with allowed_origins \"*\"");
    }
}

httplib::Server::HandlerResponse cors_handler::on_pre_routing(const httplib::Request& req,
                                                              httplib::Response& res) const {
    using HandlerResponse = httplib::Server::HandlerResponse;
    if (!policy_.enabled) {
        return HandlerResponse::Unhandled;
    }
    if (is_preflight(req)) {
        handle_preflight(req, res);
        return HandlerResponse::Handled;
    }
    if (policy_.reject_invalid_requests && req.has_header("Origin")
        && !is_origin_allowed(req.get_header_value("Origin"))) {
        reject(res);
        return HandlerResponse::Handled;
    }
    return HandlerResponse::Unhandled;
}

void cors_handler::on_post_routing(const httplib::Request& req, httplib::Response& res) const {
    if (!policy_.enabled || is_preflight(req)) {
        return;  // preflight responses are complete after on_pre_routing
    }
    if (!allows_any_origin()) {
        res.set_header("Vary", "Origin");  // response differs per origin, also for caches
    }
    const auto origin = req.get_header_value("Origin");
    if (!req.has_header("Origin") || !is_origin_allowed(origin)) {
        return;  // not a CORS request, or one the browser must block
    }
    set_origin_headers(origin, res);
    if (!policy_.exposed_headers.empty()) {
        res.set_header("Access-Control-Expose-Headers", join(policy_.exposed_headers));
    }
}

bool cors_handler::is_origin_allowed(const std::string& origin) const {
    const auto normalized = normalize_origin(origin);
    if (normalized.empty()) {
        return false;
    }
    const auto& allowed = *policy_.allowed_origins;
    return std::any_of(allowed.begin(), allowed.end(), [&](const std::string& pattern) {
        return matches_port_pattern(normalized, normalize_origin(pattern));
    });
}

bool cors_handler::is_preflight(const httplib::Request& req) {
    return req.method == "OPTIONS" && req.has_header("Origin")
        && req.has_header("Access-Control-Request-Method");
}

bool cors_handler::allows_any_origin() const {
    return contains(*policy_.allowed_origins, any_value);
}

bool cors_handler::is_method_allowed(const std::string& method) const {
    return contains(policy_.allowed_methods, any_value) || contains(policy_.allowed_methods, method);
}

std::optional<std::string> cors_handler::allowed_request_headers(const std::string& requested) const {
    const bool allow_any = contains(policy_.allowed_headers, any_value);
    std::vector<std::string> headers;
    std::istringstream stream(requested);
    std::string header;
    while (std::getline(stream, header, ',')) {
        header = trim(header);
        if (header.empty()) {
            continue;
        }
        if (!allow_any && !contains_ignore_case(policy_.allowed_headers, header)) {
            return std::nullopt;
        }
        headers.push_back(header);
    }
    return join(headers);
}

void cors_handler::set_origin_headers(const std::string& origin, httplib::Response& res) const {
    // "*" is only valid without credentials, which the constructor guarantees.
    res.set_header("Access-Control-Allow-Origin", allows_any_origin() ? any_value : origin);
    if (policy_.allow_credentials) {
        res.set_header("Access-Control-Allow-Credentials", "true");
    }
}

void cors_handler::reject(httplib::Response& res) const {
    res.status = 403;
    res.set_content("Invalid CORS request", "text/plain");
}

void cors_handler::handle_preflight(const httplib::Request& req, httplib::Response& res) const {
    res.set_header("Vary", "Origin, Access-Control-Request-Method, Access-Control-Request-Headers");
    const auto origin = req.get_header_value("Origin");
    const auto method = req.get_header_value("Access-Control-Request-Method");
    const auto headers = allowed_request_headers(req.get_header_value("Access-Control-Request-Headers"));
    if (!is_origin_allowed(origin) || !is_method_allowed(method) || !headers) {
        if (policy_.reject_invalid_requests) {
            reject(res);
        } else {
            res.status = 204;  // no CORS headers: the browser fails the preflight
        }
        return;
    }
    set_origin_headers(origin, res);
    res.set_header("Access-Control-Allow-Methods",
                   contains(policy_.allowed_methods, any_value) ? method : join(policy_.allowed_methods));
    if (!headers->empty()) {
        res.set_header("Access-Control-Allow-Headers", *headers);
    }
    if (policy_.max_age_seconds > 0) {
        res.set_header("Access-Control-Max-Age", std::to_string(policy_.max_age_seconds));
    }
    res.status = 204;
}

} // namespace mcp
