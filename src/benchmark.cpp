#include <chrono>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <random>
#include <vector>

#include "lpm/radix_trie.hpp"

int main() {
  constexpr std::size_t kTargetRoutes = 50000;
  constexpr std::size_t kLookups = 1000000;

  lpm::RadixTrie trie;
  std::mt19937 rng(0x5EED2026U);

  // Include default route + realistic distribution of /8, /16, /20, /24, /28, /32 prefixes.
  trie.insert(0U, 0U, 0xC0000201U, "eth0");
  constexpr uint8_t kLens[] = {8, 16, 20, 24, 24, 24, 28, 32};

  std::size_t idx = 0;
  while (trie.route_count() < kTargetRoutes) {
    const uint32_t ip = rng();
    const uint8_t plen = kLens[idx % (sizeof(kLens) / sizeof(kLens[0]))];
    const uint32_t nh = 0x0A000000U | static_cast<uint32_t>(idx & 0x00FFFFFFU);
    trie.insert(ip, plen, nh, "eth" + std::to_string(idx % 4));
    ++idx;
  }

  std::vector<uint32_t> queries;
  queries.reserve(kLookups);
  for (std::size_t i = 0; i < kLookups; ++i) {
    queries.push_back(rng());
  }

  uint64_t sink = 0;
  std::size_t matched = 0;

  const auto t0 = std::chrono::steady_clock::now();
  for (const uint32_t ip : queries) {
    const auto res = trie.lookup(ip);
    if (res.has_value()) {
      ++matched;
      sink ^= static_cast<uint64_t>(res->next_hop) + res->prefix_len;
    }
  }
  const auto t1 = std::chrono::steady_clock::now();

  const std::chrono::duration<double, std::nano> elapsed_ns = t1 - t0;
  const double total_ms = elapsed_ns.count() / 1e6;
  const double avg_ns = elapsed_ns.count() / static_cast<double>(kLookups);
  const double mlps = (static_cast<double>(kLookups) / (elapsed_ns.count() / 1e9)) / 1e6;

  std::cout << std::fixed << std::setprecision(2)
            << "=== LPM Radix Trie Micro-Benchmark ===\n"
            << "FIB Routes:          " << trie.route_count() << "\n"
            << "Trie Nodes:          " << trie.node_count() << "\n"
            << "Trie Memory:         " << trie.memory_bytes() << " bytes ("
            << (static_cast<double>(trie.memory_bytes()) / (1024.0 * 1024.0)) << " MiB)\n"
            << "Lookups Executed:    " << kLookups << "\n"
            << "Matched Lookups:     " << matched << " (checksum=" << sink << ")\n"
            << "Total Elapsed:       " << total_ms << " ms\n"
            << "Avg Latency:         " << avg_ns << " ns/lookup\n"
            << "Throughput:          " << mlps << " MLPS\n";

  return 0;
}
