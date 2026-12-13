#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "lpm/packet_router.hpp"
#include "lpm/pcap_parser.hpp"
#include "lpm/radix_trie.hpp"

namespace {

int g_failures = 0;

#define EXPECT_TRUE(cond)                                                     \
  do {                                                                        \
    if (!(cond)) {                                                            \
      std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << " -> " #cond   \
                << "\n";                                                      \
      ++g_failures;                                                           \
    }                                                                         \
  } while (false)

#define EXPECT_EQ(a, b)                                                       \
  do {                                                                        \
    if (!((a) == (b))) {                                                      \
      std::cerr << "[FAIL] " << __FILE__ << ":" << __LINE__ << " -> "         \
                << #a << " != " << #b << "\n";                                \
      ++g_failures;                                                           \
    }                                                                         \
  } while (false)

uint32_t ip(const char* s) {
  return lpm::RadixTrie::parse_ipv4(s).value();
}

void test_exact_and_default_route() {
  lpm::RadixTrie trie;
  trie.insert(ip("0.0.0.0"), 0, ip("192.0.2.1"), "eth0");
  trie.insert(ip("10.20.30.40"), 32, ip("10.255.3.1"), "eth3");

  const auto exact = trie.lookup(ip("10.20.30.40"));
  EXPECT_TRUE(exact.has_value());
  EXPECT_EQ(exact->prefix_len, 32);
  EXPECT_EQ(exact->next_hop, ip("10.255.3.1"));

  const auto fallback = trie.lookup(ip("8.8.4.4"));
  EXPECT_TRUE(fallback.has_value());
  EXPECT_EQ(fallback->prefix_len, 0);
  EXPECT_EQ(fallback->next_hop, ip("192.0.2.1"));
}

void test_overlapping_prefix_precedence_and_removal() {
  lpm::RadixTrie trie;
  trie.insert(ip("10.0.0.0"), 8, ip("10.1.0.1"), "eth0");
  trie.insert(ip("10.20.0.0"), 16, ip("10.2.0.1"), "eth1");
  trie.insert(ip("10.20.30.0"), 24, ip("10.3.0.1"), "eth2");
  trie.insert(ip("10.20.30.40"), 32, ip("10.4.0.1"), "eth3");

  EXPECT_EQ(trie.route_count(), 4U);
  EXPECT_EQ(trie.lookup(ip("10.20.30.40"))->prefix_len, 32);
  EXPECT_EQ(trie.lookup(ip("10.20.30.99"))->prefix_len, 24);
  EXPECT_EQ(trie.lookup(ip("10.20.99.1"))->prefix_len, 16);
  EXPECT_EQ(trie.lookup(ip("10.99.1.1"))->prefix_len, 8);
  EXPECT_TRUE(!trie.lookup(ip("172.16.1.1")).has_value());

  const std::size_t nodes_before = trie.node_count();
  EXPECT_TRUE(trie.remove(ip("10.20.30.40"), 32));
  EXPECT_EQ(trie.route_count(), 3U);
  EXPECT_TRUE(trie.node_count() < nodes_before);

  // Removing /32 must seamlessly fall back to /24 covering prefix
  const auto fallback24 = trie.lookup(ip("10.20.30.40"));
  EXPECT_TRUE(fallback24.has_value());
  EXPECT_EQ(fallback24->prefix_len, 24);
  EXPECT_EQ(fallback24->next_hop, ip("10.3.0.1"));
}

void test_cidr_parsing_and_masking() {
  uint32_t prefix = 0;
  uint8_t plen = 0;
  EXPECT_TRUE(lpm::RadixTrie::parse_cidr("192.168.10.77/24", prefix, plen));
  EXPECT_EQ(prefix, ip("192.168.10.0"));
  EXPECT_EQ(plen, 24);

  EXPECT_TRUE(lpm::RadixTrie::parse_cidr("10.1.2.3/0", prefix, plen));
  EXPECT_EQ(prefix, 0U);
  EXPECT_EQ(plen, 0);

  EXPECT_TRUE(!lpm::RadixTrie::parse_cidr("999.1.1.1/24", prefix, plen));
  EXPECT_TRUE(!lpm::RadixTrie::parse_cidr("10.0.0.1/33", prefix, plen));
}

void test_pcap_parsing_valid_checksum_options_and_errors() {
  const std::filesystem::path tmp = std::filesystem::temp_directory_path() / "lpm_test_sample.pcap";
  EXPECT_TRUE(lpm::PcapParser::write_synthetic_pcap(tmp.string()));

  const lpm::PcapParseResult res = lpm::PcapParser::parse_file(tmp.string());
  EXPECT_TRUE(res.file_ok);
  EXPECT_EQ(res.packets.size(), 8U);

  // 0: valid TCP
  EXPECT_EQ(res.packets[0].status, lpm::ParseStatus::Ok);
  EXPECT_EQ(res.packets[0].protocol, 6);
  EXPECT_EQ(res.packets[0].dst_port, 443);
  EXPECT_EQ(res.packets[0].ihl_bytes, 20);

  // 1: valid UDP with IPv4 options (IHL=6 -> 24 bytes)
  EXPECT_EQ(res.packets[1].status, lpm::ParseStatus::Ok);
  EXPECT_EQ(res.packets[1].protocol, 17);
  EXPECT_EQ(res.packets[1].ihl_bytes, 24);
  EXPECT_EQ(res.packets[1].dst_port, 53);

  // 6: corrupted IPv4 checksum
  EXPECT_EQ(res.packets[6].status, lpm::ParseStatus::BadIpv4Checksum);

  // 7: truncated TCP L4 header
  EXPECT_EQ(res.packets[7].status, lpm::ParseStatus::TruncatedL4);

  // Raw frame shorter than L2 Ethernet header (14 bytes)
  const std::vector<uint8_t> short_frame(10, 0xAA);
  const auto trunc = lpm::PcapParser::parse_frame(short_frame);
  EXPECT_EQ(trunc.status, lpm::ParseStatus::TruncatedFrame);

  std::error_code ec;
  std::filesystem::remove(tmp, ec);
}

void test_end_to_end_router_and_reports() {
  const std::filesystem::path base = std::filesystem::temp_directory_path() / "lpm_router_test";
  std::filesystem::create_directories(base);
  const auto pcap_file = base / "sample.pcap";
  const auto csv_file = base / "routes.csv";

  EXPECT_TRUE(lpm::PcapParser::write_synthetic_pcap(pcap_file.string()));
  {
    std::ofstream csv(csv_file);
    csv << "prefix,next_hop,interface\n"
        << "10.0.0.0/8,10.255.0.1,eth0\n"
        << "10.20.0.0/16,10.255.1.1,eth1\n"
        << "10.20.30.0/24,10.255.2.1,eth2\n"
        << "10.20.30.40/32,10.255.3.1,eth3\n"
        << "172.16.10.0/24,172.16.0.254,eth4\n"
        << "8.8.8.0/24,192.0.2.1,eth5\n";
  }

  lpm::RadixTrie trie;
  std::string err;
  EXPECT_TRUE(lpm::PacketRouter::load_routes_csv(csv_file.string(), trie, err));
  lpm::PacketRouter router(std::move(trie));
  const auto report = router.process_pcap(pcap_file.string(), err);
  EXPECT_TRUE(err.empty());
  EXPECT_EQ(report.total_packets, 8U);
  EXPECT_EQ(report.valid_ipv4_packets, 6U);
  EXPECT_EQ(report.malformed_packets, 2U);
  EXPECT_EQ(report.routed_packets, 5U);
  EXPECT_EQ(report.dropped_no_route, 1U);
  EXPECT_TRUE(lpm::PacketRouter::export_reports(report, (base / "reports").string()));
  EXPECT_TRUE(std::filesystem::exists(base / "reports" / "packet_report.json"));
  EXPECT_TRUE(std::filesystem::exists(base / "reports" / "packet_report.md"));

  std::error_code ec;
  std::filesystem::remove_all(base, ec);
}

}  // namespace

int main() {
  test_exact_and_default_route();
  test_overlapping_prefix_precedence_and_removal();
  test_cidr_parsing_and_masking();
  test_pcap_parsing_valid_checksum_options_and_errors();
  test_end_to_end_router_and_reports();

  if (g_failures == 0) {
    std::cout << "ALL 5 TEST SUITES PASSED (0 failures)\n";
    return 0;
  }
  std::cerr << "FAILED assertions: " << g_failures << "\n";
  return 1;
}
