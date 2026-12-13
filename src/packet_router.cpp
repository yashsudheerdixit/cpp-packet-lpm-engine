#include "lpm/packet_router.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>
#include <utility>

namespace lpm {

namespace {

std::string trim(std::string_view sv) {
  while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r')) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r')) {
    sv.remove_suffix(1);
  }
  return std::string(sv);
}

std::string proto_name(uint8_t proto) {
  switch (proto) {
    case 6:
      return "TCP";
    case 17:
      return "UDP";
    case 1:
      return "ICMP";
    default:
      return "PROTO_" + std::to_string(proto);
  }
}

}  // namespace

PacketRouter::PacketRouter(RadixTrie trie) : trie_(std::move(trie)) {}

bool PacketRouter::load_routes_csv(const std::string& csv_path, RadixTrie& trie, std::string& err) {
  std::ifstream in(csv_path);
  if (!in) {
    err = "Unable to open routes CSV: " + csv_path;
    return false;
  }

  std::string line;
  std::size_t line_no = 0;
  while (std::getline(in, line)) {
    ++line_no;
    const std::string cleaned = trim(line);
    if (cleaned.empty() || cleaned[0] == '#') {
      continue;
    }
    if (line_no == 1 && cleaned.rfind("prefix,", 0) == 0) {
      continue;
    }

    std::stringstream ss(cleaned);
    std::string cidr_str;
    std::string nh_str;
    std::string iface_str;
    if (!std::getline(ss, cidr_str, ',') || !std::getline(ss, nh_str, ',')) {
      err = "Malformed CSV line " + std::to_string(line_no) + ": " + cleaned;
      return false;
    }
    if (!std::getline(ss, iface_str, ',')) {
      iface_str = "eth0";
    }

    uint32_t prefix = 0;
    uint8_t plen = 0;
    if (!RadixTrie::parse_cidr(trim(cidr_str), prefix, plen)) {
      err = "Invalid CIDR on line " + std::to_string(line_no) + ": " + cidr_str;
      return false;
    }
    const auto nh = RadixTrie::parse_ipv4(trim(nh_str));
    if (!nh.has_value()) {
      err = "Invalid next-hop IP on line " + std::to_string(line_no) + ": " + nh_str;
      return false;
    }

    trie.insert(prefix, plen, *nh, trim(iface_str));
  }
  return true;
}

RoutingReport PacketRouter::process_pcap(const std::string& pcap_path, std::string& err) const {
  RoutingReport report;
  report.pcap_path = pcap_path;
  report.fib_routes = trie_.route_count();
  report.fib_nodes = trie_.node_count();
  report.fib_memory_bytes = trie_.memory_bytes();

  const PcapParseResult parsed = PcapParser::parse_file(pcap_path);
  if (!parsed.file_ok) {
    err = parsed.error;
    return report;
  }

  report.total_packets = static_cast<uint32_t>(parsed.packets.size());
  report.decisions.reserve(parsed.packets.size());

  for (const auto& pkt : parsed.packets) {
    PacketDecision d;
    d.index = pkt.index;
    d.parse_status = PcapParser::status_name(pkt.status);

    if (pkt.status != ParseStatus::Ok) {
      ++report.malformed_packets;
      d.protocol = (pkt.protocol != 0) ? proto_name(pkt.protocol) : "UNKNOWN";
      d.src_ip = (pkt.src_ip != 0) ? RadixTrie::format_ipv4(pkt.src_ip) : "-";
      d.dst_ip = (pkt.dst_ip != 0) ? RadixTrie::format_ipv4(pkt.dst_ip) : "-";
      d.action = "DROP_PARSE_ERROR";
      report.decisions.push_back(std::move(d));
      continue;
    }

    ++report.valid_ipv4_packets;
    if (pkt.protocol == 6) {
      ++report.tcp_packets;
    } else if (pkt.protocol == 17) {
      ++report.udp_packets;
    } else if (pkt.protocol == 1) {
      ++report.icmp_packets;
    } else {
      ++report.other_l4_packets;
    }

    d.protocol = proto_name(pkt.protocol);
    d.src_ip = RadixTrie::format_ipv4(pkt.src_ip);
    d.dst_ip = RadixTrie::format_ipv4(pkt.dst_ip);
    d.src_port = pkt.src_port;
    d.dst_port = pkt.dst_port;

    const auto match = trie_.lookup(pkt.dst_ip);
    if (match.has_value()) {
      ++report.routed_packets;
      d.matched = true;
      d.matched_prefix =
          RadixTrie::format_ipv4(match->prefix) + "/" + std::to_string(match->prefix_len);
      d.next_hop = RadixTrie::format_ipv4(match->next_hop);
      d.egress_iface = match->egress_iface;
      d.action = "FORWARD";
    } else {
      ++report.dropped_no_route;
      d.matched = false;
      d.action = "DROP_NO_ROUTE";
    }
    report.decisions.push_back(std::move(d));
  }

  return report;
}

bool PacketRouter::export_reports(const RoutingReport& report, const std::string& report_dir) {
  std::error_code ec;
  std::filesystem::create_directories(report_dir, ec);
  if (ec) {
    return false;
  }

  const std::filesystem::path dir(report_dir);
  const std::filesystem::path json_path = dir / "packet_report.json";
  const std::filesystem::path md_path = dir / "packet_report.md";

  std::ofstream jf(json_path);
  if (!jf) {
    return false;
  }
  jf << "{\n"
     << "  \"pcap_path\": \"" << report.pcap_path << "\",\n"
     << "  \"fib\": {\n"
     << "    \"routes\": " << report.fib_routes << ",\n"
     << "    \"nodes\": " << report.fib_nodes << ",\n"
     << "    \"memory_bytes\": " << report.fib_memory_bytes << "\n"
     << "  },\n"
     << "  \"summary\": {\n"
     << "    \"total_packets\": " << report.total_packets << ",\n"
     << "    \"valid_ipv4_packets\": " << report.valid_ipv4_packets << ",\n"
     << "    \"malformed_packets\": " << report.malformed_packets << ",\n"
     << "    \"routed_packets\": " << report.routed_packets << ",\n"
     << "    \"dropped_no_route\": " << report.dropped_no_route << ",\n"
     << "    \"tcp_packets\": " << report.tcp_packets << ",\n"
     << "    \"udp_packets\": " << report.udp_packets << ",\n"
     << "    \"icmp_packets\": " << report.icmp_packets << "\n"
     << "  },\n"
     << "  \"decisions\": [\n";
  for (std::size_t i = 0; i < report.decisions.size(); ++i) {
    const auto& d = report.decisions[i];
    jf << "    {\"index\": " << d.index << ", \"status\": \"" << d.parse_status
       << "\", \"protocol\": \"" << d.protocol << "\", \"src_ip\": \"" << d.src_ip
       << "\", \"dst_ip\": \"" << d.dst_ip << "\", \"src_port\": " << d.src_port
       << ", \"dst_port\": " << d.dst_port
       << ", \"matched_prefix\": \"" << d.matched_prefix
       << "\", \"next_hop\": \"" << d.next_hop
       << "\", \"iface\": \"" << d.egress_iface
       << "\", \"action\": \"" << d.action << "\"}";
    if (i + 1 < report.decisions.size()) {
      jf << ",";
    }
    jf << "\n";
  }
  jf << "  ]\n}\n";

  std::ofstream mf(md_path);
  if (!mf) {
    return false;
  }
  mf << "# Packet LPM Routing Report\n\n"
     << "- **PCAP Input:** `" << report.pcap_path << "`\n"
     << "- **FIB Size:** `" << report.fib_routes << "` routes / `" << report.fib_nodes
     << "` trie nodes (`" << report.fib_memory_bytes << "` bytes)\n"
     << "- **Total Packets:** `" << report.total_packets << "` | **Valid IPv4:** `"
     << report.valid_ipv4_packets << "` | **Malformed/Bad Checksum:** `"
     << report.malformed_packets << "`\n"
     << "- **Routed (`FORWARD`):** `" << report.routed_packets << "` | **Dropped (`NO_ROUTE`):** `"
     << report.dropped_no_route << "`\n"
     << "- **L4 Breakdown:** TCP=`" << report.tcp_packets << "`, UDP=`" << report.udp_packets
     << "`, ICMP=`" << report.icmp_packets << "`\n\n"
     << "| # | Status | Proto | Source | Destination | LPM Prefix | Next-Hop | Action |\n"
     << "| --- | --- | --- | --- | --- | --- | --- | --- |\n";
  for (const auto& d : report.decisions) {
    const std::string pref = d.matched_prefix.empty() ? "-" : "`" + d.matched_prefix + "`";
    const std::string nh = d.next_hop.empty() ? "-" : "`" + d.next_hop + " (" + d.egress_iface + ")`";
    mf << "| " << d.index << " | `" << d.parse_status << "` | " << d.protocol << " | `"
       << d.src_ip << "` | `" << d.dst_ip << "` | " << pref << " | " << nh << " | `"
       << d.action << "` |\n";
  }

  return static_cast<bool>(jf) && static_cast<bool>(mf);
}

}  // namespace lpm
