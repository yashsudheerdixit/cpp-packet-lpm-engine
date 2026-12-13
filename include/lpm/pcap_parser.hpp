#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace lpm {

enum class ParseStatus {
  Ok,
  NonIpv4Ethertype,
  TruncatedFrame,
  InvalidIpv4Header,
  BadIpv4Checksum,
  TruncatedL4,
};

struct ParsedPacket {
  uint32_t index{0};
  uint32_t ts_sec{0};
  uint32_t ts_usec{0};
  uint32_t captured_len{0};
  uint32_t wire_len{0};

  ParseStatus status{ParseStatus::Ok};

  // L2 Ethernet
  std::array<uint8_t, 6> src_mac{};
  std::array<uint8_t, 6> dst_mac{};
  uint16_t ethertype{0};

  // L3 IPv4
  uint8_t ihl_bytes{0};
  uint8_t ttl{0};
  uint8_t protocol{0};
  uint16_t ip_total_len{0};
  uint16_t ipv4_checksum{0};
  uint32_t src_ip{0};
  uint32_t dst_ip{0};

  // L4 TCP / UDP
  uint16_t src_port{0};
  uint16_t dst_port{0};
  uint8_t tcp_flags{0};
  uint32_t tcp_seq{0};
};

struct PcapParseResult {
  bool file_ok{false};
  std::string error{};
  uint32_t linktype{0};
  std::vector<ParsedPacket> packets{};
};

class PcapParser {
 public:
  static ParsedPacket parse_frame(std::span<const uint8_t> frame, uint32_t index = 0,
                                  uint32_t ts_sec = 0, uint32_t ts_usec = 0,
                                  uint32_t wire_len = 0);

  static PcapParseResult parse_file(const std::string& path);

  static uint16_t compute_ipv4_checksum(std::span<const uint8_t> header);

  static bool write_synthetic_pcap(const std::string& path);

  static std::string status_name(ParseStatus status);
};

}  // namespace lpm
