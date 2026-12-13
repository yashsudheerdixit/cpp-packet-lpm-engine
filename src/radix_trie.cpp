#include "lpm/radix_trie.hpp"

#include <charconv>
#include <sstream>
#include <utility>
#include <vector>

namespace lpm {

RadixTrie::RadixTrie() : root_(std::make_unique<Node>()) {}

RadixTrie::~RadixTrie() = default;

uint32_t RadixTrie::mask_prefix(uint32_t ip, uint8_t prefix_len) noexcept {
  if (prefix_len == 0) {
    return 0U;
  }
  if (prefix_len >= 32) {
    return ip;
  }
  const uint32_t mask = ~((1U << (32U - prefix_len)) - 1U);
  return ip & mask;
}

std::size_t RadixTrie::memory_bytes() const noexcept {
  return node_count_ * sizeof(Node);
}

bool RadixTrie::insert(uint32_t prefix, uint8_t prefix_len, uint32_t next_hop,
                       std::string egress_iface) {
  if (prefix_len > 32) {
    return false;
  }

  const uint32_t masked = mask_prefix(prefix, prefix_len);
  Node* node = root_.get();

  for (uint8_t depth = 0; depth < prefix_len; ++depth) {
    const uint32_t mask = 1U << (31U - depth);
    const uint32_t bit = (masked & mask) ? 1U : 0U;
    if (!node->children[bit]) {
      node->children[bit] = std::make_unique<Node>();
      ++node_count_;
    }
    node = node->children[bit].get();
  }

  if (!node->has_route) {
    ++route_count_;
  }
  node->has_route = true;
  node->route = RouteEntry{
      .prefix = masked,
      .prefix_len = prefix_len,
      .next_hop = next_hop,
      .egress_iface = std::move(egress_iface),
  };
  return true;
}

bool RadixTrie::remove(uint32_t prefix, uint8_t prefix_len) {
  if (prefix_len > 32) {
    return false;
  }

  const uint32_t masked = mask_prefix(prefix, prefix_len);
  Node* node = root_.get();
  std::vector<std::pair<Node*, uint32_t>> path;
  path.reserve(prefix_len);

  for (uint8_t depth = 0; depth < prefix_len; ++depth) {
    const uint32_t mask = 1U << (31U - depth);
    const uint32_t bit = (masked & mask) ? 1U : 0U;
    if (!node->children[bit]) {
      return false;
    }
    path.emplace_back(node, bit);
    node = node->children[bit].get();
  }

  if (!node->has_route) {
    return false;
  }

  node->has_route = false;
  node->route = RouteEntry{};
  --route_count_;

  for (auto it = path.rbegin(); it != path.rend(); ++it) {
    Node* parent = it->first;
    const uint32_t bit = it->second;
    Node* child = parent->children[bit].get();
    if (!child->has_route && !child->children[0] && !child->children[1]) {
      parent->children[bit].reset();
      --node_count_;
    } else {
      break;
    }
  }
  return true;
}

std::optional<RouteEntry> RadixTrie::lookup(uint32_t ipv4) const {
  const Node* node = root_.get();
  const RouteEntry* best_match = nullptr;

  for (uint8_t depth = 0; node != nullptr; ++depth) {
    if (node->has_route) {
      best_match = &node->route;
    }
    if (depth == 32) {
      break;
    }
    const uint32_t mask = 1U << (31U - depth);
    const uint32_t bit = (ipv4 & mask) ? 1U : 0U;
    node = node->children[bit].get();
  }

  if (best_match == nullptr) {
    return std::nullopt;
  }
  return *best_match;
}

std::optional<uint32_t> RadixTrie::parse_ipv4(std::string_view text) {
  uint32_t octets[4]{0, 0, 0, 0};
  std::size_t start = 0;

  for (int i = 0; i < 4; ++i) {
    const std::size_t dot = (i < 3) ? text.find('.', start) : text.size();
    if (i < 3 && dot == std::string_view::npos) {
      return std::nullopt;
    }
    const std::string_view part = text.substr(start, dot - start);
    if (part.empty() || part.size() > 3) {
      return std::nullopt;
    }
    unsigned int val = 0;
    const auto [ptr, ec] = std::from_chars(part.data(), part.data() + part.size(), val);
    if (ec != std::errc{} || ptr != part.data() + part.size() || val > 255U) {
      return std::nullopt;
    }
    octets[i] = static_cast<uint32_t>(val);
    start = dot + 1;
  }

  if (start != text.size() + 1) {
    return std::nullopt;
  }

  return (octets[0] << 24U) | (octets[1] << 16U) | (octets[2] << 8U) | octets[3];
}

bool RadixTrie::parse_cidr(std::string_view cidr, uint32_t& prefix_out, uint8_t& len_out) {
  const std::size_t slash = cidr.find('/');
  if (slash == std::string_view::npos) {
    return false;
  }
  const auto ip = parse_ipv4(cidr.substr(0, slash));
  if (!ip.has_value()) {
    return false;
  }
  const std::string_view len_str = cidr.substr(slash + 1);
  if (len_str.empty() || len_str.size() > 2) {
    return false;
  }
  unsigned int plen = 0;
  const auto [ptr, ec] = std::from_chars(len_str.data(), len_str.data() + len_str.size(), plen);
  if (ec != std::errc{} || ptr != len_str.data() + len_str.size() || plen > 32U) {
    return false;
  }

  len_out = static_cast<uint8_t>(plen);
  prefix_out = mask_prefix(*ip, len_out);
  return true;
}

std::string RadixTrie::format_ipv4(uint32_t ip) {
  std::ostringstream out;
  out << ((ip >> 24U) & 0xFFU) << '.' << ((ip >> 16U) & 0xFFU) << '.'
      << ((ip >> 8U) & 0xFFU) << '.' << (ip & 0xFFU);
  return out.str();
}

}  // namespace lpm
