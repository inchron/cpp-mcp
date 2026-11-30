/**
 * @file mcp_host_validator_test.cpp
 * @brief Tests for the Host header validation
 */

#include <gtest/gtest.h>
#include "mcp_host_validator.h"

#include <algorithm>

using mcp::host_validator;
using mcp::matches_port_pattern;

TEST(PortPatternTest, ExactPatternMatchesCaseInsensitive) {
    EXPECT_TRUE(matches_port_pattern("LocalHost:8080", "localhost:8080"));
    EXPECT_FALSE(matches_port_pattern("localhost:8081", "localhost:8080"));
    EXPECT_FALSE(matches_port_pattern("localhost", "localhost:8080"));
}

TEST(PortPatternTest, PortWildcardMatchesAnyOrNoPort) {
    EXPECT_TRUE(matches_port_pattern("localhost:6274", "localhost:*"));
    EXPECT_TRUE(matches_port_pattern("localhost", "localhost:*"));
    EXPECT_TRUE(matches_port_pattern("http://[::1]:3000", "http://[::1]:*"));
    EXPECT_FALSE(matches_port_pattern("localhost:abc", "localhost:*"));
    EXPECT_FALSE(matches_port_pattern("localhost.evil.com:80", "localhost:*"));
    EXPECT_FALSE(matches_port_pattern("localhost:", "localhost:*"));
}

TEST(PortPatternTest, StarMatchesEverything) {
    EXPECT_TRUE(matches_port_pattern("evil.example.com:80", "*"));
}

TEST(LoopbackHostTest, RecognizesLoopbackBindAddresses) {
    EXPECT_TRUE(mcp::is_loopback_host("localhost"));
    EXPECT_TRUE(mcp::is_loopback_host("127.0.0.1"));
    EXPECT_TRUE(mcp::is_loopback_host("::1"));
    EXPECT_FALSE(mcp::is_loopback_host("0.0.0.0"));
    EXPECT_FALSE(mcp::is_loopback_host("myhost.example.com"));
}

TEST(HostValidatorTest, LoopbackHostsUseServerPort) {
    EXPECT_EQ(host_validator::loopback_hosts(8080),
              (std::vector<std::string>{ "localhost:8080", "127.0.0.1:8080", "[::1]:8080" }));
}

TEST(HostValidatorTest, LoopbackHostsOnDefaultPortIncludeBareNames) {
    const auto hosts = host_validator::loopback_hosts(80);
    EXPECT_EQ(hosts.size(), 6u);
    EXPECT_NE(std::find(hosts.begin(), hosts.end(), "localhost"), hosts.end());
}

TEST(HostValidatorTest, AcceptsOnlyListedHosts) {
    host_validator validator(host_validator::loopback_hosts(8080));

    EXPECT_TRUE(validator.is_allowed("localhost:8080"));
    EXPECT_TRUE(validator.is_allowed("127.0.0.1:8080"));
    EXPECT_TRUE(validator.is_allowed("[::1]:8080"));
    EXPECT_FALSE(validator.is_allowed("localhost:9090"));
    EXPECT_FALSE(validator.is_allowed("evil.example.com:8080"));
    EXPECT_FALSE(validator.is_allowed(""));
}

TEST(HostValidatorTest, WildcardAcceptsAnyHostIncludingMissing) {
    host_validator validator({ "*" });

    EXPECT_TRUE(validator.is_allowed("evil.example.com:8080"));
    EXPECT_TRUE(validator.is_allowed(""));
}

TEST(HostValidatorTest, EmptyListAcceptsNothing) {
    host_validator validator({});

    EXPECT_FALSE(validator.is_allowed("localhost:8080"));
}
