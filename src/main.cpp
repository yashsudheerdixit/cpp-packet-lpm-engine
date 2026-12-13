#include <iostream>
#include <string>
#include <utility>

#include "lpm/packet_router.hpp"
#include "lpm/pcap_parser.hpp"
#include "lpm/radix_trie.hpp"

namespace {

void print_usage(const char* prog) {
  std::cerr << "Usage:\n"
            << "  " << prog << " --generate-sample <output.pcap>\n"
            << "  " << prog << " --pcap <input.pcap> --routes <routes.csv> [--report-dir <dir>]\n";
}

}  // namespace

int main(int argc, char* argv[]) {
  std::string generate_path;
  std::string pcap_path;
  std::string routes_path;
  std::string report_dir = "reports";

  for (int i = 1; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--generate-sample" && i + 1 < argc) {
      generate_path = argv[++i];
    } else if (arg == "--pcap" && i + 1 < argc) {
      pcap_path = argv[++i];
    } else if (arg == "--routes" && i + 1 < argc) {
      routes_path = argv[++i];
    } else if (arg == "--report-dir" && i + 1 < argc) {
      report_dir = argv[++i];
    } else if (arg == "--help" || arg == "-h") {
      print_usage(argv[0]);
      return 0;
    } else {
      std::cerr << "Unknown or incomplete argument: " << arg << "\n";
      print_usage(argv[0]);
      return 1;
    }
  }

  if (!generate_path.empty()) {
    if (!lpm::PcapParser::write_synthetic_pcap(generate_path)) {
      std::cerr << "Failed to write synthetic PCAP to: " << generate_path << "\n";
      return 1;
    }
    std::cout << "Generated synthetic PCAP: " << generate_path << "\n";
    return 0;
  }

  if (pcap_path.empty() || routes_path.empty()) {
    print_usage(argv[0]);
    return 1;
  }

  lpm::RadixTrie trie;
  std::string err;
  if (!lpm::PacketRouter::load_routes_csv(routes_path, trie, err)) {
    std::cerr << "Route load error: " << err << "\n";
    return 1;
  }

  lpm::PacketRouter router(std::move(trie));
  const lpm::RoutingReport report = router.process_pcap(pcap_path, err);
  if (!err.empty()) {
    std::cerr << "PCAP processing error: " << err << "\n";
    return 1;
  }

  if (!lpm::PacketRouter::export_reports(report, report_dir)) {
    std::cerr << "Failed to write reports into directory: " << report_dir << "\n";
    return 1;
  }

  std::cout << "Processed " << report.total_packets << " packets (" << report.valid_ipv4_packets
            << " valid IPv4, " << report.malformed_packets << " malformed) | Routed="
            << report.routed_packets << " | Dropped(NO_ROUTE)=" << report.dropped_no_route
            << "\nExported: " << report_dir << "/packet_report.json and " << report_dir
            << "/packet_report.md\n";
  return 0;
}
