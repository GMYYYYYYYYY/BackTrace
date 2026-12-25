#ifndef SEND_HPP
#define SEND_HPP

#include <arpa/inet.h>
#include <atomic>
#include <bit>
#include <boost/asio/ip/network_v6.hpp>
#include <cstdint>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <net/if.h>
#include <netinet/ether.h>
#include <netinet/icmp6.h>
#include <netinet/ip6.h>
#include <string>
#include <sys/mman.h>
#include <thread>
#include <unistd.h>
#include <vector>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <boost/asio.hpp>
#include <boost/property_tree/ini_parser.hpp>
#include <boost/property_tree/ptree.hpp>

#include "QuasiRandom.hpp"  
#include "rate_limiter.hpp"
#include "timestamp.hpp"
#include "random_generator.hpp"

static void checksum(void *pkt) {
  struct ip6_hdr *ip6h = (struct ip6_hdr *)pkt;
  struct icmp6_hdr *icmp6h = (struct icmp6_hdr *)(ip6h + 1);
  icmp6h->icmp6_cksum = 0;
  uint32_t sum = 0;

  for (int i = 0; i < 8; i++) {
    sum += ip6h->ip6_src.s6_addr16[i];
    sum += ip6h->ip6_dst.s6_addr16[i];
  }
  sum += ip6h->ip6_plen;
  sum += htons(ip6h->ip6_nxt);
  uint16_t *data = (uint16_t *)(ip6h + 1);
  ssize_t data_len = ntohs(ip6h->ip6_plen);
  while (data_len > 1) {
    sum += *data++;
    data_len -= 2;
  }
  if (data_len > 0) {
    sum += *data & ntohs(0xff00);
  }
  sum = (sum >> 16) + (sum & 0xFFFF);
  sum = (sum >> 16) + (sum & 0xFFFF);
  icmp6h->icmp6_cksum = uint16_t(~sum);
}

struct range {
  uint64_t stun;
  uint64_t count;
};

class PacketSender {
public:
  PacketSender(const std::string ini, RateLimiter& rate_limiter)
      : rate_limiter_(rate_limiter) {
    boost::property_tree::ptree pt;
    boost::property_tree::ini_parser::read_ini(ini, pt);
    std::string if_name = pt.get<std::string>("Network.if_name");
    this->if_index = if_nametoindex(if_name.c_str());
    if (this->if_index <= 0)
      std::abort();
    std::string dst_mac_str = pt.get<std::string>("Network.gw_addr");
    if (!ether_aton_r(dst_mac_str.c_str(), &this->dst_mac))
      std::abort();
    std::string ip6_src_str = pt.get<std::string>("Network.src_addr");
    if (inet_pton(AF_INET6, ip6_src_str.c_str(), &this->ip6_src) != 1)
      std::abort();
    // 从config.ini读取txt前缀列表文件路径
    std::string prefix_list_path = pt.get<std::string>("Option.prefix_list");
    // 读取txt文件，解析所有前缀到列表中
    this->prefix_list = read_prefix_list(prefix_list_path);
    if (this->prefix_list.empty()) {
      std::abort();
    }
    uint64_t seed = std::random_device{}(); 
    this->shared_period = 1;
    while (this->shared_period < this->prefix_list.size())
    {
      this->shared_period <<= 1;
    }
    this->prefix_selector = new LinearCongruentialGenerator(this->shared_period);
    // 创建生成器时添加调试信息
    for (size_t i = 0; i < this->prefix_list.size(); ++i) {
        const auto& prefix = this->prefix_list[i];
        try {
            auto generator = std::make_unique<AdaptiveQuasiRandomGenerator>(prefix, seed);
            this->prefix_generators.push_back(std::move(generator));
            auto lengths = this->prefix_generators.back()->get_possible_subnet_lengths();
        } catch (const std::invalid_argument& e) {
            throw;
        }
    }
  }
  

~PacketSender() {
  delete this->prefix_selector;
}

void make(unsigned char *tx_buf, const std::string& ipv6_addr) {
    struct ip6_hdr *ip6h;
    struct icmp6_hdr *icmp6h;
    /* IPv6 header setup */
    ip6h = (struct ip6_hdr *)tx_buf;
    /* ICMPv6 header setup */
    icmp6h = (struct icmp6_hdr *)(ip6h + 1);
    ip6h->ip6_flow = std::rand();
    ip6h->ip6_vfc = 0x60;
    ip6h->ip6_plen = htons(sizeof(struct icmp6_hdr));
    ip6h->ip6_nxt = IPPROTO_ICMPV6;
    ip6h->ip6_hlim = 255;  // 保持TTL=255
    memcpy(&ip6h->ip6_src, &this->ip6_src, sizeof(struct in6_addr));
    
    if (inet_pton(AF_INET6, ipv6_addr.c_str(), &ip6h->ip6_dst) != 1) {
      std::abort();
    }

    icmp6h->icmp6_type = ICMP6_ECHO_REQUEST;
    icmp6h->icmp6_code = 0;
    icmp6h->icmp6_id = 255;  // 保持ID与TTL一致
    size_t seed = boost::hash_range(ip6h->ip6_dst.s6_addr, ip6h->ip6_dst.s6_addr + 16);
    boost::hash_combine(seed, icmp6h->icmp6_id);
    icmp6h->icmp6_seq = static_cast<uint16_t>(seed);
    icmp6h->icmp6_cksum = 0;
    checksum(ip6h);
}

uint64_t get_sent_packets() const {
    return sent_packets_.load(std::memory_order_relaxed);
}

void run(const std::atomic<bool>& stop_flag) {
    int fd = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IPV6));
    if (fd == -1) {
      std::abort();
    }
    shutdown(fd, SHUT_RD);

    struct sockaddr_ll tx_sockaddr;
    memset(&tx_sockaddr, 0, sizeof(struct sockaddr_ll));
    tx_sockaddr.sll_family = AF_PACKET;
    tx_sockaddr.sll_protocol = htons(ETH_P_IPV6);
    tx_sockaddr.sll_halen = ETH_ALEN;
    tx_sockaddr.sll_ifindex = this->if_index;
    memcpy(tx_sockaddr.sll_addr, &this->dst_mac, ETH_ALEN);

    unsigned char tx_buf[1024];
    memset(&tx_buf, 0, 1024);

    size_t num_prefixes = this->prefix_generators.size();
 
    while (!stop_flag.load(std::memory_order_relaxed)) {
        bool found_valid = false;
        for (size_t attempts = 0; attempts < this->shared_period; ++attempts) {
            if (stop_flag.load(std::memory_order_relaxed)) {
                break;
            }
            // 使用 LCG 选择前缀索引
            this->prefix_selector->update();
            size_t generator_index = this->prefix_selector->state % num_prefixes;
            auto& generator = this->prefix_generators[generator_index];
            std::string ipv6_addr = generator->generate_next_random_address();
            
            if (!ipv6_addr.empty()) {
                found_valid = true;
                rate_limiter_.pass();
                this->make(tx_buf, ipv6_addr);  
                if (sendto(fd, tx_buf,
                           sizeof(struct ip6_hdr) + sizeof(struct icmp6_hdr), 0,
                           (struct sockaddr *)&tx_sockaddr, sizeof(tx_sockaddr)) < 0) {
                    std::abort();
                }
                sent_packets_.fetch_add(1, std::memory_order_relaxed);
                break;
            }
        }
        
        if (!found_valid) {
            break;  // 所有生成器都已耗尽
        }
    }
    close(fd);
}

private:
  // 存储前缀列表和对应的生成器
  int if_index;
  struct ether_addr dst_mac;
  struct in6_addr ip6_src;
  RateLimiter& rate_limiter_;
  std::vector<Prefix> prefix_list;
  std::vector<std::unique_ptr<AdaptiveQuasiRandomGenerator>> prefix_generators; 
  LinearCongruentialGenerator* prefix_selector;
  uint64_t shared_period{1};
  std::atomic<uint64_t> sent_packets_{0};
  
  // 读取前缀列表文件
  std::vector<Prefix> read_prefix_list(const std::string& file_path) {
      std::vector<Prefix> list;
      std::ifstream file(file_path);
      if (!file.is_open()) {
        std::cerr << "错误：无法打开前缀列表文件: " << file_path << std::endl;
        return list;
      }
      
      std::string line;
      int line_number = 0;
      while (std::getline(file, line)) {
          line_number++;
          // 跳过空行和注释
          if (line.empty() || line[0] == '#') continue;
          // 去除首尾空格
          size_t start = line.find_first_not_of(" \t");
          size_t end = line.find_last_not_of(" \t");
          if (start == std::string::npos) continue; 
          
          std::string prefix_str = line.substr(start, end - start + 1);
          
          try {
              auto net6 = boost::asio::ip::make_network_v6(prefix_str);
              Prefix p;
              auto bytes = net6.network().to_bytes();
              memcpy(p.addr, bytes.data(), 16);
              p.prefix_len = net6.prefix_length();
              
              if (p.prefix_len < 0 || p.prefix_len > 128) {
                  continue;
              }
              
              list.push_back(p);
              
          } catch (const std::exception& e) {
              continue;
          }
      }
      file.close();
      return list;
     }
};

#endif    

