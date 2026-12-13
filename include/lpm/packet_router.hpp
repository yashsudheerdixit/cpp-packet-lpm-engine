#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "lpm/pcap_parser.hpp"
#include "lpm/radix_trie.hpp"

namespace lpm {

struct PacketDecision {
  uint32_t index{0};
  std::string parse_status{};
  std::string protocol{};
  std::string src_ip{};
  std::string dst_ip{};
  uint16_t src_port{0};
  uint16_t dst_port{0};
  bool matched{false};
  std::string matched_prefix{};
  std::string next_hop{};
  std::string egress_iface{};
  std::string action{};
};

struct RoutingReport {
  std::string pcap_path{};
  std::size_t fib_routes{0};
  std::size_t fib_nodes{0};
  std::size_t fib_memory_bytes{0};

  uint32_t total_packets{0};
  uint32_t valid_ipv4_packets{0};
  uint32_t malformed_packets{0};
  uint32_t routed_packets{0};
  uint32_t dropped_no_route{0};

  uint32_t tcp_packets{0};
  uint32_t udp_packets{0};
  uint32_t icmp_packets{0};
  uint32_t other_l4_packets{0};

  std::vector<PacketDecision> decisions{};
};

class PacketRouter {
 public:
  explicit PacketRouter(RadixTrie trie);

  static bool load_routes_csv(const std::string& csv_path, RadixTrie& trie, std::string& err);

  [[nodiscard]] RoutingReport process_pcap(const std::string& pcap_path, std::string& err) const;

  static bool export_reports(const RoutingReport& report, const std::string& report_dir);

 private:
  RadixTrie trie_;
};

}  // namespace lpm
