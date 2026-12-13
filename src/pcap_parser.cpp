#include "lpm/pcap_parser.hpp"

#include <cstring>
#include <fstream>
#include <iterator>

namespace lpm {

namespace {

constexpr uint16_t kEthertypeIpv4 = 0x0800;
constexpr uint8_t kProtoIcmp = 1;
constexpr uint8_t kProtoTcp = 6;
constexpr uint8_t kProtoUdp = 17;

uint32_t read_u32_le(std::span<const uint8_t> buf, std::size_t off) noexcept {
  return static_cast<uint32_t>(buf[off]) | (static_cast<uint32_t>(buf[off + 1]) << 8U) |
         (static_cast<uint32_t>(buf[off + 2]) << 16U) |
         (static_cast<uint32_t>(buf[off + 3]) << 24U);
}

uint16_t read_u16_be(std::span<const uint8_t> buf, std::size_t off) noexcept {
  return (static_cast<uint16_t>(buf[off]) << 8U) | static_cast<uint16_t>(buf[off + 1]);
}

uint32_t read_u32_be(std::span<const uint8_t> buf, std::size_t off) noexcept {
  return (static_cast<uint32_t>(buf[off]) << 24U) |
         (static_cast<uint32_t>(buf[off + 1]) << 16U) |
         (static_cast<uint32_t>(buf[off + 2]) << 8U) | static_cast<uint32_t>(buf[off + 3]);
}

void write_u16_le(std::vector<uint8_t>& out, uint16_t v) {
  out.push_back(static_cast<uint8_t>(v & 0xFFU));
  out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
}

void write_u32_le(std::vector<uint8_t>& out, uint32_t v) {
  out.push_back(static_cast<uint8_t>(v & 0xFFU));
  out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
  out.push_back(static_cast<uint8_t>((v >> 16U) & 0xFFU));
  out.push_back(static_cast<uint8_t>((v >> 24U) & 0xFFU));
}

void write_u16_be(std::vector<uint8_t>& out, uint16_t v) {
  out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
  out.push_back(static_cast<uint8_t>(v & 0xFFU));
}

void write_u32_be(std::vector<uint8_t>& out, uint32_t v) {
  out.push_back(static_cast<uint8_t>((v >> 24U) & 0xFFU));
  out.push_back(static_cast<uint8_t>((v >> 16U) & 0xFFU));
  out.push_back(static_cast<uint8_t>((v >> 8U) & 0xFFU));
  out.push_back(static_cast<uint8_t>(v & 0xFFU));
}

std::vector<uint8_t> build_eth_ipv4_packet(uint32_t src_ip, uint32_t dst_ip, uint8_t proto,
                                           uint16_t src_port, uint16_t dst_port,
                                           bool with_ip_options = false,
                                           bool corrupt_checksum = false) {
  std::vector<uint8_t> frame;
  frame.reserve(96);

  // L2 Ethernet (14 bytes)
  const uint8_t dst_mac[6] = {0x00, 0x1B, 0x21, 0xAA, 0xBB, 0x01};
  const uint8_t src_mac[6] = {0x00, 0x1B, 0x21, 0xCC, 0xDD, 0x02};
  frame.insert(frame.end(), std::begin(dst_mac), std::end(dst_mac));
  frame.insert(frame.end(), std::begin(src_mac), std::end(src_mac));
  write_u16_be(frame, kEthertypeIpv4);

  const uint8_t ihl_words = with_ip_options ? 6 : 5;
  const uint16_t ip_hdr_len = static_cast<uint16_t>(ihl_words * 4);
  const uint16_t l4_len = (proto == kProtoTcp) ? 20 : 8;
  const uint16_t total_len = ip_hdr_len + l4_len;

  const std::size_t ip_start = frame.size();
  frame.push_back(static_cast<uint8_t>((4U << 4U) | ihl_words));
  frame.push_back(0x00);
  write_u16_be(frame, total_len);
  write_u16_be(frame, 0x1234);
  write_u16_be(frame, 0x4000);  // DF
  frame.push_back(64);          // TTL
  frame.push_back(proto);
  write_u16_be(frame, 0x0000);  // Checksum placeholder
  write_u32_be(frame, src_ip);
  write_u32_be(frame, dst_ip);

  if (with_ip_options) {
    // 4-byte NOP padding option
    frame.push_back(0x01);
    frame.push_back(0x01);
    frame.push_back(0x01);
    frame.push_back(0x00);
  }

  uint16_t csum = PcapParser::compute_ipv4_checksum(
      std::span<const uint8_t>(frame.data() + ip_start, ip_hdr_len));
  if (corrupt_checksum) {
    csum ^= 0x00FFU;
  }
  frame[ip_start + 10] = static_cast<uint8_t>((csum >> 8U) & 0xFFU);
  frame[ip_start + 11] = static_cast<uint8_t>(csum & 0xFFU);

  if (proto == kProtoTcp) {
    write_u16_be(frame, src_port);
    write_u16_be(frame, dst_port);
    write_u32_be(frame, 0x00001001U);  // seq
    write_u32_be(frame, 0x00000000U);  // ack
    frame.push_back(0x50);             // data offset 5 (20 bytes)
    frame.push_back(0x02);             // SYN flag
    write_u16_be(frame, 64240);
    write_u16_be(frame, 0x0000);
    write_u16_be(frame, 0x0000);
  } else if (proto == kProtoUdp) {
    write_u16_be(frame, src_port);
    write_u16_be(frame, dst_port);
    write_u16_be(frame, 8);
    write_u16_be(frame, 0x0000);
  } else {
    // ICMP Echo Request (8 bytes)
    frame.push_back(8);
    frame.push_back(0);
    write_u16_be(frame, 0);
    write_u16_be(frame, 1);
    write_u16_be(frame, 1);
  }

  return frame;
}

}  // namespace

uint16_t PcapParser::compute_ipv4_checksum(std::span<const uint8_t> header) {
  uint32_t sum = 0;
  for (std::size_t i = 0; i + 1 < header.size(); i += 2) {
    sum += read_u16_be(header, i);
  }
  if ((header.size() % 2U) != 0U) {
    sum += static_cast<uint32_t>(header.back()) << 8U;
  }
  while ((sum >> 16U) != 0U) {
    sum = (sum & 0xFFFFU) + (sum >> 16U);
  }
  return static_cast<uint16_t>(~sum & 0xFFFFU);
}

ParsedPacket PcapParser::parse_frame(std::span<const uint8_t> frame, uint32_t index,
                                     uint32_t ts_sec, uint32_t ts_usec, uint32_t wire_len) {
  ParsedPacket pkt;
  pkt.index = index;
  pkt.ts_sec = ts_sec;
  pkt.ts_usec = ts_usec;
  pkt.captured_len = static_cast<uint32_t>(frame.size());
  pkt.wire_len = (wire_len == 0) ? pkt.captured_len : wire_len;

  if (frame.size() < 14U) {
    pkt.status = ParseStatus::TruncatedFrame;
    return pkt;
  }

  std::memcpy(pkt.dst_mac.data(), frame.data(), 6);
  std::memcpy(pkt.src_mac.data(), frame.data() + 6, 6);
  pkt.ethertype = read_u16_be(frame, 12);

  if (pkt.ethertype != kEthertypeIpv4) {
    pkt.status = ParseStatus::NonIpv4Ethertype;
    return pkt;
  }

  constexpr std::size_t l3_off = 14U;
  if (frame.size() < l3_off + 20U) {
    pkt.status = ParseStatus::TruncatedFrame;
    return pkt;
  }

  const uint8_t ver_ihl = frame[l3_off];
  const uint8_t version = (ver_ihl >> 4U) & 0x0FU;
  const uint8_t ihl = ver_ihl & 0x0FU;
  if (version != 4U || ihl < 5U) {
    pkt.status = ParseStatus::InvalidIpv4Header;
    return pkt;
  }

  const std::size_t hdr_bytes = static_cast<std::size_t>(ihl) * 4U;
  if (frame.size() < l3_off + hdr_bytes) {
    pkt.status = ParseStatus::TruncatedFrame;
    return pkt;
  }

  pkt.ihl_bytes = static_cast<uint8_t>(hdr_bytes);
  pkt.ip_total_len = read_u16_be(frame, l3_off + 2);
  pkt.ttl = frame[l3_off + 8];
  pkt.protocol = frame[l3_off + 9];
  pkt.ipv4_checksum = read_u16_be(frame, l3_off + 10);
  pkt.src_ip = read_u32_be(frame, l3_off + 12);
  pkt.dst_ip = read_u32_be(frame, l3_off + 16);

  const uint16_t verify = compute_ipv4_checksum(frame.subspan(l3_off, hdr_bytes));
  if (verify != 0U) {
    pkt.status = ParseStatus::BadIpv4Checksum;
    return pkt;
  }

  const std::size_t l4_off = l3_off + hdr_bytes;
  if (pkt.protocol == kProtoTcp) {
    if (frame.size() < l4_off + 20U) {
      pkt.status = ParseStatus::TruncatedL4;
      return pkt;
    }
    pkt.src_port = read_u16_be(frame, l4_off);
    pkt.dst_port = read_u16_be(frame, l4_off + 2);
    pkt.tcp_seq = read_u32_be(frame, l4_off + 4);
    pkt.tcp_flags = frame[l4_off + 13];
  } else if (pkt.protocol == kProtoUdp) {
    if (frame.size() < l4_off + 8U) {
      pkt.status = ParseStatus::TruncatedL4;
      return pkt;
    }
    pkt.src_port = read_u16_be(frame, l4_off);
    pkt.dst_port = read_u16_be(frame, l4_off + 2);
  }

  pkt.status = ParseStatus::Ok;
  return pkt;
}

PcapParseResult PcapParser::parse_file(const std::string& path) {
  PcapParseResult result;
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    result.error = "Unable to open PCAP file: " + path;
    return result;
  }

  std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                             std::istreambuf_iterator<char>());
  if (bytes.size() < 24U) {
    result.error = "PCAP file shorter than 24-byte global header";
    return result;
  }

  const std::span<const uint8_t> buf(bytes);
  const uint32_t magic = read_u32_le(buf, 0);
  bool big_endian = false;
  if (magic == 0xA1B2C3D4U || magic == 0xA1B23C4DU) {
    big_endian = false;
  } else if (magic == 0xD4C3B2A1U || magic == 0x4D3CB2A1U) {
    big_endian = true;
  } else {
    result.error = "Unsupported PCAP magic header";
    return result;
  }

  auto u32 = [&](std::size_t off) -> uint32_t {
    return big_endian ? read_u32_be(buf, off) : read_u32_le(buf, off);
  };

  result.linktype = u32(20);
  std::size_t offset = 24U;
  uint32_t index = 0;

  while (offset + 16U <= bytes.size()) {
    const uint32_t ts_sec = u32(offset);
    const uint32_t ts_usec = u32(offset + 4);
    const uint32_t cap_len = u32(offset + 8);
    const uint32_t wire_len = u32(offset + 12);
    offset += 16U;

    if (cap_len > bytes.size() - offset) {
      ParsedPacket trunc = parse_frame(buf.subspan(offset), index++, ts_sec, ts_usec, wire_len);
      trunc.status = ParseStatus::TruncatedFrame;
      result.packets.push_back(trunc);
      break;
    }

    result.packets.push_back(
        parse_frame(buf.subspan(offset, cap_len), index++, ts_sec, ts_usec, wire_len));
    offset += cap_len;
  }

  result.file_ok = true;
  return result;
}

bool PcapParser::write_synthetic_pcap(const std::string& path) {
  std::vector<uint8_t> out;
  out.reserve(1024);

  // Classic microsecond little-endian PCAP global header
  write_u32_le(out, 0xA1B2C3D4U);
  write_u16_le(out, 2);
  write_u16_le(out, 4);
  write_u32_le(out, 0);
  write_u32_le(out, 0);
  write_u32_le(out, 65535);
  write_u32_le(out, 1);  // LINKTYPE_ETHERNET

  const std::vector<std::vector<uint8_t>> frames = {
      // 0: Exact /32 match (10.20.30.40) TCP
      build_eth_ipv4_packet(0xC0A8010AU, 0x0A141E28U, kProtoTcp, 51000, 443, false, false),
      // 1: /24 match with IPv4 options (IHL=6 -> 24B IP header) (10.20.30.99) UDP
      build_eth_ipv4_packet(0xC0A8010BU, 0x0A141E63U, kProtoUdp, 5353, 53, true, false),
      // 2: /16 match (10.20.5.12) UDP
      build_eth_ipv4_packet(0xC0A8010CU, 0x0A14050CU, kProtoUdp, 42000, 8080, false, false),
      // 3: /24 match (172.16.10.25) TCP
      build_eth_ipv4_packet(0xC0A8010DU, 0xAC100A19U, kProtoTcp, 39100, 22, false, false),
      // 4: /24 match (8.8.8.8) ICMP
      build_eth_ipv4_packet(0xC0A8010EU, 0x08080808U, kProtoIcmp, 0, 0, false, false),
      // 5: Unroutable (192.168.99.99) TCP -> dropped (NO_ROUTE) when no 0.0.0.0/0
      build_eth_ipv4_packet(0xC0A8010FU, 0xC0A86363U, kProtoTcp, 55000, 80, false, false),
      // 6: Bad IPv4 header checksum
      build_eth_ipv4_packet(0xC0A80110U, 0x0A141E28U, kProtoTcp, 55001, 443, false, true),
  };

  // 7: Truncated L4 TCP packet
  auto truncated = build_eth_ipv4_packet(0xC0A80111U, 0x0A141E28U, kProtoTcp, 55002, 80, false, false);
  truncated.resize(14U + 20U + 6U);  // Slice off rest of TCP header

  std::vector<std::vector<uint8_t>> all_frames = frames;
  all_frames.push_back(std::move(truncated));

  uint32_t sec = 1734115200U;
  for (const auto& frame : all_frames) {
    write_u32_le(out, sec++);
    write_u32_le(out, 1000U);
    write_u32_le(out, static_cast<uint32_t>(frame.size()));
    write_u32_le(out, static_cast<uint32_t>(frame.size()));
    out.insert(out.end(), frame.begin(), frame.end());
  }

  std::ofstream file(path, std::ios::binary);
  if (!file) {
    return false;
  }
  file.write(reinterpret_cast<const char*>(out.data()),
             static_cast<std::streamsize>(out.size()));
  return static_cast<bool>(file);
}

std::string PcapParser::status_name(ParseStatus status) {
  switch (status) {
    case ParseStatus::Ok:
      return "OK";
    case ParseStatus::NonIpv4Ethertype:
      return "NON_IPV4";
    case ParseStatus::TruncatedFrame:
      return "TRUNCATED_FRAME";
    case ParseStatus::InvalidIpv4Header:
      return "INVALID_IPV4";
    case ParseStatus::BadIpv4Checksum:
      return "BAD_IPV4_CHECKSUM";
    case ParseStatus::TruncatedL4:
      return "TRUNCATED_L4";
  }
  return "UNKNOWN";
}

}  // namespace lpm
