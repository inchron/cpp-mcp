/**
 * @file mcp_cors_test.cpp
 * @brief Tests for the CORS handler
 */

#include <gtest/gtest.h>
#include "mcp_cors.h"
#include "mcp_server.h"

#include <stdexcept>
#include <thread>

using mcp::cors_handler;
using mcp::cors_policy;
using HandlerResponse = httplib::Server::HandlerResponse;

namespace {

const std::string app_origin = "https://app.example.com";
const std::string evil_origin = "https://evil.example.com";
const std::string preflight_vary = "Origin, Access-Control-Request-Method, Access-Control-Request-Headers";

using origin_list = std::vector<std::string>;

cors_policy make_restricted_policy() {
    cors_policy policy;
    policy.allowed_origins = origin_list{ app_origin };
    return policy;
}

void install(const cors_handler& handler, httplib::Server& server) {
    server.set_pre_routing_handler([&](const httplib::Request& req, httplib::Response& res) {
        return handler.on_pre_routing(req, res);
    });
    server.set_post_routing_handler([&](const httplib::Request& req, httplib::Response& res) {
        handler.on_post_routing(req, res);
    });
}

// Starts an mcp::server, runs the requests against it, stops the server.
template <typename Requests>
void with_server(mcp::server::configuration conf, Requests requests) {
    mcp::server server(conf);
    ASSERT_TRUE(server.start(false));
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    httplib::Client client("localhost", conf.port);
    requests(client);
    server.stop();
}

httplib::Request make_request(const std::string& method, const std::string& origin) {
    httplib::Request req;
    req.method = method;
    req.path = "/mcp";
    if (!origin.empty()) {
        req.set_header("Origin", origin);
    }
    return req;
}

httplib::Request make_preflight(const std::string& origin, const std::string& method,
                                const std::string& headers) {
    auto req = make_request("OPTIONS", origin);
    req.set_header("Access-Control-Request-Method", method);
    if (!headers.empty()) {
        req.set_header("Access-Control-Request-Headers", headers);
    }
    return req;
}

// Runs a request through both hooks like httplib does; route_status simulates the route.
httplib::Response process(const cors_handler& handler, const httplib::Request& req,
                          int route_status = 200) {
    httplib::Response res;
    if (handler.on_pre_routing(req, res) == HandlerResponse::Unhandled) {
        res.status = route_status;
    }
    handler.on_post_routing(req, res);
    return res;
}

} // namespace

// --- Configuration ---

TEST(CorsPolicyTest, CredentialsWithWildcardOriginAreRejected) {
    cors_policy policy;
    policy.allow_credentials = true;
    EXPECT_THROW(cors_handler{ policy }, std::invalid_argument);
}

TEST(CorsPolicyTest, OriginsAreComparedAsSerializedOrigins) {
    auto policy = make_restricted_policy();
    policy.allowed_origins = origin_list{ "https://App.Example.com/" };
    cors_handler handler(policy);

    EXPECT_TRUE(handler.is_origin_allowed(app_origin));
    EXPECT_FALSE(handler.is_origin_allowed("https://app.example.com:8443"));
    EXPECT_FALSE(handler.is_origin_allowed("http://app.example.com"));
    EXPECT_FALSE(handler.is_origin_allowed("null"));
}

TEST(CorsPolicyTest, OriginPortWildcardMatchesAnyPortOfThatOrigin) {
    auto policy = make_restricted_policy();
    policy.allowed_origins = origin_list{ "http://localhost:*" };
    cors_handler handler(policy);

    EXPECT_TRUE(handler.is_origin_allowed("http://localhost:6274"));
    EXPECT_TRUE(handler.is_origin_allowed("http://localhost"));
    EXPECT_FALSE(handler.is_origin_allowed("https://localhost:6274"));
    EXPECT_FALSE(handler.is_origin_allowed("http://localhost.evil.com:6274"));
}

TEST(CorsPolicyTest, UnsetOriginsAllowAnyOrigin) {
    cors_handler handler{ cors_policy{} };

    EXPECT_TRUE(handler.is_origin_allowed("https://any.example.com"));
}

// --- Actual (non-preflight) requests ---

TEST(CorsActualRequestTest, NonCorsRequestGetsNoCorsHeaders) {
    cors_handler handler{ cors_policy{} };
    auto res = process(handler, make_request("POST", ""));

    EXPECT_EQ(res.status, 200);
    EXPECT_FALSE(res.has_header("Access-Control-Allow-Origin"));
    EXPECT_FALSE(res.has_header("Access-Control-Expose-Headers"));
}

TEST(CorsActualRequestTest, WildcardPolicySendsWildcardWithoutVary) {
    cors_handler handler{ cors_policy{} };
    auto res = process(handler, make_request("POST", app_origin));

    EXPECT_EQ(res.get_header_value("Access-Control-Allow-Origin"), "*");
    EXPECT_EQ(res.get_header_value("Access-Control-Expose-Headers"), "Mcp-Session-Id, MCP-Protocol-Version");
    EXPECT_FALSE(res.has_header("Vary"));
    EXPECT_FALSE(res.has_header("Access-Control-Allow-Credentials"));
}

TEST(CorsActualRequestTest, ActualResponseHasNoPreflightHeaders) {
    cors_handler handler{ cors_policy{} };
    auto res = process(handler, make_request("POST", app_origin));

    EXPECT_FALSE(res.has_header("Access-Control-Allow-Methods"));
    EXPECT_FALSE(res.has_header("Access-Control-Allow-Headers"));
    EXPECT_FALSE(res.has_header("Access-Control-Max-Age"));
}

TEST(CorsActualRequestTest, AllowedOriginIsEchoedWithVary) {
    cors_handler handler(make_restricted_policy());
    auto res = process(handler, make_request("POST", app_origin));

    EXPECT_EQ(res.status, 200);
    EXPECT_EQ(res.get_header_value("Access-Control-Allow-Origin"), app_origin);
    EXPECT_EQ(res.get_header_value("Vary"), "Origin");
}

TEST(CorsActualRequestTest, VaryIsSentForNonCorsRequestOfOriginDependentPolicy) {
    cors_handler handler(make_restricted_policy());
    auto res = process(handler, make_request("GET", ""));

    EXPECT_EQ(res.get_header_value("Vary"), "Origin");
    EXPECT_FALSE(res.has_header("Access-Control-Allow-Origin"));
}

TEST(CorsActualRequestTest, CredentialsHeaderIsSentWhenEnabled) {
    auto policy = make_restricted_policy();
    policy.allow_credentials = true;
    cors_handler handler(policy);
    auto res = process(handler, make_request("GET", app_origin));

    EXPECT_EQ(res.get_header_value("Access-Control-Allow-Origin"), app_origin);
    EXPECT_EQ(res.get_header_value("Access-Control-Allow-Credentials"), "true");
}

TEST(CorsActualRequestTest, DisallowedOriginIsRejected) {
    cors_handler handler(make_restricted_policy());
    auto res = process(handler, make_request("POST", evil_origin));

    EXPECT_EQ(res.status, 403);
    EXPECT_FALSE(res.has_header("Access-Control-Allow-Origin"));
}

TEST(CorsActualRequestTest, DisallowedOriginPassesWithoutHeadersWhenRejectionDisabled) {
    auto policy = make_restricted_policy();
    policy.reject_invalid_requests = false;
    cors_handler handler(policy);
    auto res = process(handler, make_request("POST", evil_origin));

    EXPECT_EQ(res.status, 200);
    EXPECT_FALSE(res.has_header("Access-Control-Allow-Origin"));
}

// --- Preflight requests ---

TEST(CorsPreflightTest, ValidPreflightIsAnswered) {
    cors_handler handler(make_restricted_policy());
    auto res = process(handler, make_preflight(app_origin, "POST", "content-type, mcp-session-id"));

    EXPECT_EQ(res.status, 204);
    EXPECT_EQ(res.get_header_value("Access-Control-Allow-Origin"), app_origin);
    EXPECT_EQ(res.get_header_value("Access-Control-Allow-Methods"), "GET, POST, DELETE");
    EXPECT_EQ(res.get_header_value("Access-Control-Allow-Headers"), "content-type, mcp-session-id");
    EXPECT_EQ(res.get_header_value("Access-Control-Max-Age"), "600");
    EXPECT_EQ(res.get_header_value("Vary"), preflight_vary);
    EXPECT_FALSE(res.has_header("Access-Control-Expose-Headers"));
}

TEST(CorsPreflightTest, PreflightWithoutRequestHeadersOmitsAllowHeaders) {
    cors_handler handler(make_restricted_policy());
    auto res = process(handler, make_preflight(app_origin, "GET", ""));

    EXPECT_EQ(res.status, 204);
    EXPECT_FALSE(res.has_header("Access-Control-Allow-Headers"));
}

TEST(CorsPreflightTest, DisallowedOriginIsRejected) {
    cors_handler handler(make_restricted_policy());
    auto res = process(handler, make_preflight(evil_origin, "POST", ""));

    EXPECT_EQ(res.status, 403);
    EXPECT_FALSE(res.has_header("Access-Control-Allow-Origin"));
}

TEST(CorsPreflightTest, DisallowedMethodIsRejected) {
    cors_handler handler(make_restricted_policy());
    auto res = process(handler, make_preflight(app_origin, "PUT", ""));

    EXPECT_EQ(res.status, 403);
    EXPECT_FALSE(res.has_header("Access-Control-Allow-Origin"));
}

TEST(CorsPreflightTest, DisallowedHeaderIsRejected) {
    cors_handler handler(make_restricted_policy());
    auto res = process(handler, make_preflight(app_origin, "POST", "content-type, x-custom"));

    EXPECT_EQ(res.status, 403);
    EXPECT_FALSE(res.has_header("Access-Control-Allow-Origin"));
}

TEST(CorsPreflightTest, InvalidPreflightWithoutRejectionGetsNoCorsHeaders) {
    auto policy = make_restricted_policy();
    policy.reject_invalid_requests = false;
    cors_handler handler(policy);
    auto res = process(handler, make_preflight(app_origin, "PUT", ""));

    EXPECT_EQ(res.status, 204);
    EXPECT_FALSE(res.has_header("Access-Control-Allow-Origin"));
    EXPECT_FALSE(res.has_header("Access-Control-Allow-Methods"));
}

TEST(CorsPreflightTest, WildcardMethodsAndHeadersEchoTheRequest) {
    auto policy = make_restricted_policy();
    policy.allowed_methods = { "*" };
    policy.allowed_headers = { "*" };
    cors_handler handler(policy);
    auto res = process(handler, make_preflight(app_origin, "PATCH", "x-custom"));

    EXPECT_EQ(res.status, 204);
    EXPECT_EQ(res.get_header_value("Access-Control-Allow-Methods"), "PATCH");
    EXPECT_EQ(res.get_header_value("Access-Control-Allow-Headers"), "x-custom");
}

TEST(CorsPreflightTest, PlainOptionsRequestIsRoutedNormally) {
    cors_handler handler{ cors_policy{} };
    auto req = make_request("OPTIONS", app_origin);  // no Access-Control-Request-Method
    httplib::Response res;

    EXPECT_EQ(handler.on_pre_routing(req, res), HandlerResponse::Unhandled);
}

TEST(CorsPreflightTest, DisabledPolicyDoesNothing) {
    auto policy = make_restricted_policy();
    policy.enabled = false;
    cors_handler handler(policy);
    auto res = process(handler, make_preflight(evil_origin, "PUT", ""), 404);

    EXPECT_EQ(res.status, 404);
    EXPECT_FALSE(res.has_header("Vary"));
}

// --- Integration ---

TEST(CorsHandlerTest, InstalledHooksWorkEndToEnd) {
    cors_handler handler(make_restricted_policy());
    httplib::Server server;
    install(handler, server);
    server.Post("/mcp", [](const httplib::Request&, httplib::Response& res) {
        res.set_content("{}", "application/json");
    });
    const int port = server.bind_to_any_port("127.0.0.1");
    std::thread thread([&] { server.listen_after_bind(); });
    server.wait_until_ready();

    httplib::Client client("127.0.0.1", port);
    auto ok = client.Post("/mcp", { { "Origin", app_origin } }, "{}", "application/json");
    auto bad = client.Post("/mcp", { { "Origin", evil_origin } }, "{}", "application/json");
    auto preflight = client.Options("/mcp", { { "Origin", app_origin },
                                              { "Access-Control-Request-Method", "POST" } });
    server.stop();
    thread.join();

    ASSERT_TRUE(ok && bad && preflight);
    EXPECT_EQ(ok->status, 200);
    EXPECT_EQ(ok->get_header_value("Access-Control-Allow-Origin"), app_origin);
    EXPECT_EQ(bad->status, 403);
    EXPECT_EQ(preflight->status, 204);
}

// --- mcp::server defaults ---

TEST(CorsServerTest, LoopbackServerAllowsLocalWebAppsOnAnyPort) {
    mcp::server::configuration conf;
    conf.host = "127.0.0.1";
    conf.port = 8085;
    const std::string local_app = "http://localhost:6274";
    with_server(conf, [&](httplib::Client& client) {
        auto preflight = client.Options("/mcp", { { "Origin", local_app },
                                                  { "Access-Control-Request-Method", "POST" },
                                                  { "Access-Control-Request-Headers", "content-type" } });
        auto mcp_post = client.Post("/mcp", { { "Origin", local_app } }, "{}", "application/json");
        auto message_post = client.Post("/message", { { "Origin", local_app } }, "{}", "application/json");

        ASSERT_TRUE(preflight && mcp_post && message_post);
        EXPECT_EQ(preflight->status, 204);
        EXPECT_EQ(preflight->get_header_value("Access-Control-Allow-Origin"), local_app);
        EXPECT_EQ(preflight->get_header_value("Access-Control-Allow-Headers"), "content-type");
        for (const auto* res : { &*mcp_post, &*message_post }) {
            EXPECT_EQ(res->get_header_value_count("Access-Control-Allow-Origin"), 1u);
            EXPECT_EQ(res->get_header_value("Access-Control-Allow-Origin"), local_app);
            EXPECT_EQ(res->get_header_value("Vary"), "Origin");
            EXPECT_FALSE(res->has_header("Access-Control-Allow-Methods"));
        }
    });
}

TEST(CorsServerTest, LoopbackServerRejectsRemoteWebsites) {
    mcp::server::configuration conf;
    conf.host = "localhost";
    conf.port = 8085;
    with_server(conf, [&](httplib::Client& client) {
        auto post = client.Post("/mcp", { { "Origin", evil_origin } }, "{}", "application/json");

        ASSERT_TRUE(post);
        EXPECT_EQ(post->status, 403);
    });
}

TEST(CorsServerTest, LoopbackServerRejectsForeignHostHeader) {
    mcp::server::configuration conf;
    conf.host = "localhost";
    conf.port = 8085;
    with_server(conf, [&](httplib::Client& client) {
        // DNS rebinding: same-origin GET without Origin, but with the attacker's Host
        auto rebound = client.Get("/mcp", httplib::Headers{ { "Host", "evil.example.com:8085" } });
        auto wrong_port = client.Get("/mcp", httplib::Headers{ { "Host", "localhost:9999" } });
        auto local = client.Get("/mcp");

        ASSERT_TRUE(rebound && wrong_port && local);
        EXPECT_EQ(rebound->status, 421);
        EXPECT_EQ(wrong_port->status, 421);
        EXPECT_NE(local->status, 421);
    });
}

TEST(CorsServerTest, ExplicitAllowedHostsOverrideLoopbackDefault) {
    mcp::server::configuration conf;
    conf.host = "localhost";
    conf.port = 8085;
    conf.allowed_hosts = std::vector<std::string>{ "mcp.internal:*" };
    with_server(conf, [&](httplib::Client& client) {
        auto internal = client.Get("/mcp", httplib::Headers{ { "Host", "mcp.internal:8085" } });
        auto local = client.Get("/mcp");

        ASSERT_TRUE(internal && local);
        EXPECT_NE(internal->status, 421);
        EXPECT_EQ(local->status, 421);
    });
}

TEST(CorsServerTest, NonLoopbackServerAllowsAnyHostAndOrigin) {
    mcp::server::configuration conf;
    conf.host = "0.0.0.0";
    conf.port = 8086;
    with_server(conf, [&](httplib::Client& client) {
        auto post = client.Post("/mcp", { { "Host", "mcp.example.com" }, { "Origin", app_origin } },
                                "{}", "application/json");

        ASSERT_TRUE(post);
        EXPECT_NE(post->status, 421);
        EXPECT_NE(post->status, 403);
        EXPECT_EQ(post->get_header_value("Access-Control-Allow-Origin"), "*");
    });
}
