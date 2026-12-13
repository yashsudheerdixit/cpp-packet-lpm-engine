#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace lpm {

struct RouteEntry {
  uint32_t prefix{0};
  uint8_t prefix_len{0};
  uint32_t next_hop{0};
  std::string egress_iface{"eth0"};
};

class RadixTrie {
 public:
  RadixTrie();
  ~RadixTrie();

  RadixTrie(const RadixTrie&) = delete;
  RadixTrie& operator=(const RadixTrie&) = delete;
  RadixTrie(RadixTrie&&) noexcept = default;
  RadixTrie& operator=(RadixTrie&&) noexcept = default;

  bool insert(uint32_t prefix, uint8_t prefix_len, uint32_t next_hop,
              std::string egress_iface = "eth0");
  bool remove(uint32_t prefix, uint8_t prefix_len);

  [[nodiscard]] std::optional<RouteEntry> lookup(uint32_t ipv4) const;

  [[nodiscard]] std::size_t route_count() const noexcept { return route_count_; }
  [[nodiscard]] std::size_t node_count() const noexcept { return node_count_; }
  [[nodiscard]] std::size_t memory_bytes() const noexcept;

  static uint32_t mask_prefix(uint32_t ip, uint8_t prefix_len) noexcept;
  static std::optional<uint32_t> parse_ipv4(std::string_view text);
  static bool parse_cidr(std::string_view cidr, uint32_t& prefix_out, uint8_t& len_out);
  static std::string format_ipv4(uint32_t ip);

 private:
  struct Node {
    std::unique_ptr<Node> children[2]{nullptr, nullptr};
    bool has_route{false};
    RouteEntry route{};
  };

  std::unique_ptr<Node> root_;
  std::size_t route_count_{0};
  std::size_t node_count_{1};
};

}  // namespace lpm
