#ifndef RECEIVE_HPP
#define RECEIVE_HPP
#include <algorithm>
#include <iostream>
#include <string>
#include <iomanip>
#include <thread>
#include <atomic>
#include <fstream>
#include <cstring>
#include <vector>
#include <cstdint>
#include <sstream>
#include <boost/functional/hash.hpp>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <netinet/in.h>
#include <boost/property_tree/ini_parser.hpp>
#include <boost/property_tree/ptree.hpp>
#include <netinet/ether.h>
#include <netinet/icmp6.h>
#include <netinet/ip6.h>
#include <pcap.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <mutex>
#include <net/if.h>
#include <unistd.h>  

class PacketHandlerCleaner {
private:
    struct in6_addr* src_addr;
    struct in6_addr* target_addr;
    char* src_str;
    char* target_str;
    
public:
    PacketHandlerCleaner() 
        : src_addr(nullptr), target_addr(nullptr), 
          src_str(nullptr), target_str(nullptr) {}
    
    ~PacketHandlerCleaner() {
        cleanup();
    }
    
    void set_addresses(struct in6_addr* src, struct in6_addr* target) {
        src_addr = src;
        target_addr = target;
    }
    
    void set_strings(char* src, char* target) {
        src_str = src;
        target_str = target;
    }
    
    void cleanup() {
        if (src_addr) memset(src_addr, 0, sizeof(struct in6_addr));
        if (target_addr) memset(target_addr, 0, sizeof(struct in6_addr));
        if (src_str) memset(src_str, 0, INET6_ADDRSTRLEN);
        if (target_str) memset(target_str, 0, INET6_ADDRSTRLEN);
    }
};

#define MIN_CAP_LEN 110

#include "rate_limiter.hpp"

// 仅用于 Backwalk 阶段的接口去重：16 Mbit（2 MiB），4 个哈希函数。
class IPv6BloomFilter {
private:
    static constexpr size_t kNumBits = 1ULL << 24;
    static constexpr size_t kNumHashes = 4;
    std::vector<uint64_t> bits_;

    static size_t hash_address(const in6_addr& addr, size_t seed) {
        boost::hash_range(seed, addr.s6_addr, addr.s6_addr + 16);
        return seed;
    }

public:
    IPv6BloomFilter() : bits_((kNumBits + 63) / 64, 0) {}

    bool contains(const in6_addr& addr) const {
        for (size_t i = 0; i < kNumHashes; ++i) {
            const size_t bit = hash_address(addr, i) & (kNumBits - 1);
            if ((bits_[bit / 64] & (1ULL << (bit % 64))) == 0) {
                return false;
            }
        }
        return true;
    }

    void insert(const in6_addr& addr) {
        for (size_t i = 0; i < kNumHashes; ++i) {
            const size_t bit = hash_address(addr, i) & (kNumBits - 1);
            bits_[bit / 64] |= 1ULL << (bit % 64);
        }
    }

    void clear() {
        std::fill(bits_.begin(), bits_.end(), 0);
    }
};

static bool check_modificaton(struct ip6_hdr *ip6h, struct icmp6_hdr *icmp6h) {
    size_t seed = boost::hash_range(ip6h->ip6_dst.s6_addr, ip6h->ip6_dst.s6_addr + 16);
    boost::hash_combine(seed, icmp6h->icmp6_id);
    return icmp6h->icmp6_seq != static_cast<uint16_t>(seed);
}

class RecursiveProber {
private:
    pcap_t* handle;
    struct bpf_program fp;
    int if_index;
    struct ether_addr dst_mac;
    struct in6_addr ip6_src;
    int send_fd;
    struct sockaddr_ll tx_sockaddr;
    RateLimiter& rate_limiter_;

    std::ofstream log_file;
    std::mutex log_mutex;
    std::mutex send_mutex;
    std::mutex record_mutex;
    std::atomic<bool> stopped_{false};
    bool filter_compiled_{false};

    std::atomic<uint64_t> rx_total_{0};
    std::atomic<uint64_t> rx_short_{0};
    std::atomic<uint64_t> rx_bad_type_{0};
    std::atomic<uint64_t> rx_bad_hash_{0};
    std::atomic<uint64_t> rx_logged_{0};
    std::atomic<uint64_t> backwalk_sent_{0};

    // 全局记录：仅在 Backwalk 阶段由 DU/TX 响应更新。
    IPv6BloomFilter backwalk_interface_filter;
    uint8_t tx_buf[sizeof(struct ip6_hdr) + sizeof(struct icmp6_hdr)];

    void write_log(const std::string& content) {
        std::lock_guard<std::mutex> lock(log_mutex);
        if (log_file.is_open()) {
            log_file << content << std::endl;
            log_file.flush();
        }
    }

    void log_packet_hexdump(const struct pcap_pkthdr* pkt_header, const u_char* pkt_data) {
        std::lock_guard<std::mutex> lock(log_mutex);
        if (!log_file.is_open()) return;
        
        std::ostringstream hex_oss;
        hex_oss << "完整报文十六进制转储 (" << pkt_header->caplen << " 字节):\n";
        
        for (size_t i = 0; i < pkt_header->caplen; i++) {
            if (i % 16 == 0) {
                if (i > 0) hex_oss << "\n";
                hex_oss << std::hex << std::setw(4) << std::setfill('0') << i << ": ";
            }
            hex_oss << std::hex << std::setw(2) << std::setfill('0') 
                   << static_cast<int>(pkt_data[i]) << " ";
        }
        hex_oss << std::dec << "\n";
        
        log_file << hex_oss.str();
    }
    static void calculate_checksum(struct ip6_hdr* ip6h, struct icmp6_hdr* icmp6h) {
        icmp6h->icmp6_cksum = 0;
        uint32_t sum = 0;

        for (int i = 0; i < 8; i++) {
            sum += ntohs(ip6h->ip6_src.s6_addr16[i]);
            sum += ntohs(ip6h->ip6_dst.s6_addr16[i]);
        }
        sum += ntohs(ip6h->ip6_plen);
        sum += ip6h->ip6_nxt;

        uint16_t* data = (uint16_t*)icmp6h;
        ssize_t data_len = ntohs(ip6h->ip6_plen);
        while (data_len > 1) {
            sum += ntohs(*data++);
            data_len -= 2;
        }
        if (data_len > 0) {
            sum += ntohs(*data) & 0xff00;
        }
        while (sum >> 16) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        icmp6h->icmp6_cksum = htons(~static_cast<uint16_t>(sum));
    }

    void send_probe(const struct in6_addr& target_addr, uint8_t ttl) {
        // Bootstrap 与 Feedback 共用同一个全局限速器。
        rate_limiter_.pass();

        std::lock_guard<std::mutex> lock(send_mutex);
        struct ip6_hdr *ip6h = (struct ip6_hdr *)tx_buf;
        struct icmp6_hdr *icmp6h = (struct icmp6_hdr *)(ip6h + 1);

        ip6h->ip6_flow = std::rand();
        ip6h->ip6_vfc = 0x60;
        ip6h->ip6_plen = htons(sizeof(struct icmp6_hdr));
        ip6h->ip6_nxt = IPPROTO_ICMPV6;
        ip6h->ip6_hlim = ttl;
        memcpy(&ip6h->ip6_src, &this->ip6_src, sizeof(struct in6_addr));
        memcpy(&ip6h->ip6_dst, &target_addr, sizeof(struct in6_addr));

        icmp6h->icmp6_type = ICMP6_ECHO_REQUEST;
        icmp6h->icmp6_code = 0;
        icmp6h->icmp6_id = ttl;

        size_t seed = 0;
        boost::hash_range(seed, ip6h->ip6_dst.s6_addr, ip6h->ip6_dst.s6_addr + 16);
        boost::hash_combine(seed, icmp6h->icmp6_id);
        icmp6h->icmp6_seq = static_cast<uint16_t>(seed);

        calculate_checksum(ip6h, icmp6h);

        if (sendto(send_fd, tx_buf,
                   sizeof(struct ip6_hdr) + sizeof(struct icmp6_hdr),
                   0, (struct sockaddr*)&tx_sockaddr, sizeof(tx_sockaddr)) >= 0) {
            backwalk_sent_.fetch_add(1, std::memory_order_relaxed);
        }
    }

    // 记录源地址到全局集合和对应目标地址的路径中
    void record_src_addr(const struct in6_addr& target_addr, const struct in6_addr& src_addr) {
        std::lock_guard<std::mutex> lock(record_mutex);
        // 添加到全局源地址记录
        backwalk_interface_filter.insert(src_addr);
    }

    // 检查是否应该继续对当前目标地址进行递归探测
    bool should_continue_probing(const struct in6_addr& target_addr, const struct in6_addr& src_addr) {
        std::lock_guard<std::mutex> lock(record_mutex);
        if (backwalk_interface_filter.contains(src_addr)) {
            // 获取目标地址字符串用于日志
            char target_str[INET6_ADDRSTRLEN], src_str[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &target_addr, target_str, sizeof(target_str));
            inet_ntop(AF_INET6, &src_addr, src_str, sizeof(src_str));
           return false;  // 停止探测
        }
        return true;  // 继续探测
    }

    static void packet_handler(u_char* user, const struct pcap_pkthdr* pkt_header,
                               const u_char* pkt_data) {
        RecursiveProber* prober = reinterpret_cast<RecursiveProber*>(user);
        prober->rx_total_.fetch_add(1, std::memory_order_relaxed);
        struct in6_addr src_addr = IN6ADDR_ANY_INIT;
        struct in6_addr target_addr = IN6ADDR_ANY_INIT;
        char src_str[INET6_ADDRSTRLEN] = {0};
        char target_str[INET6_ADDRSTRLEN] = {0};
        PacketHandlerCleaner cleaner;
        cleaner.set_addresses(&src_addr, &target_addr);
        cleaner.set_strings(src_str, target_str);
        if (pkt_header->caplen < MIN_CAP_LEN) {
            prober->rx_short_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        auto* recv_ip6h = (struct ip6_hdr*)(pkt_data + sizeof(struct ethhdr));
        auto* recv_icmp6h = (struct icmp6_hdr*)(recv_ip6h + 1);

        auto* send_ip6h = (struct ip6_hdr*)(recv_icmp6h + 1);
        auto* send_icmp6h = (struct icmp6_hdr*)(send_ip6h + 1);

        uint8_t recv_icmp_type = recv_icmp6h->icmp6_type;
        uint8_t recv_icmp_code = recv_icmp6h->icmp6_code;
        if (recv_icmp_type != ICMP6_DST_UNREACH &&
            recv_icmp_type != ICMP6_TIME_EXCEEDED) {
            prober->rx_bad_type_.fetch_add(1, std::memory_order_relaxed);
            return;
        }

        if (check_modificaton(send_ip6h, send_icmp6h)) {
            prober->rx_bad_hash_.fetch_add(1, std::memory_order_relaxed);
            return;
        }

        std::memcpy(&src_addr, &recv_ip6h->ip6_src, sizeof(struct in6_addr));
        std::memcpy(&target_addr, &send_ip6h->ip6_dst, sizeof(struct in6_addr));
        uint8_t current_icmp_id = send_icmp6h->icmp6_id; // 保存当前icmp->id值
        inet_ntop(AF_INET6, &src_addr, src_str, sizeof(src_str));
        inet_ntop(AF_INET6, &target_addr, target_str, sizeof(target_str));

        std::ostringstream log_oss;
        log_oss << target_str
                << ' '
                << src_str
                << ' '
                << static_cast<int>(current_icmp_id)
                << ' '
                << static_cast<int>(recv_icmp_type)
                << ' '
                << static_cast<int>(recv_icmp_code);
        prober->write_log(log_oss.str());
        prober->rx_logged_.fetch_add(1, std::memory_order_relaxed);
        // Preprobe（ID=255）只启动 Backwalk，不查询或更新全局去重集合。
        if (current_icmp_id == 255) {
            // 计算发送 Hop Limit 与引用报文中剩余 Hop Limit 的差值。
            uint8_t inner_ttl = send_ip6h->ip6_hlim;
            uint8_t id_diff = static_cast<uint8_t>(
                abs(static_cast<int>(current_icmp_id) - static_cast<int>(inner_ttl)));
            if (id_diff <= 1 || id_diff > 30) {
                return;
            }
            prober->send_probe(target_addr, id_diff - 1);
            return;
        }

        // 只有 Backwalk 的 DU/TX 响应参与 early-stop 去重。
        bool should_continue = prober->should_continue_probing(target_addr, src_addr);
        prober->record_src_addr(target_addr, src_addr);
        if (!should_continue || current_icmp_id <= 1) {
            return;
        }
        prober->send_probe(target_addr, current_icmp_id - 1);
    }

public:
    struct Stats {
        uint64_t rx_total;
        uint64_t rx_short;
        uint64_t rx_bad_type;
        uint64_t rx_bad_hash;
        uint64_t rx_logged;
        uint64_t backwalk_sent;
    };

    Stats get_stats() const {
        return {
            rx_total_.load(std::memory_order_relaxed),
            rx_short_.load(std::memory_order_relaxed),
            rx_bad_type_.load(std::memory_order_relaxed),
            rx_bad_hash_.load(std::memory_order_relaxed),
            rx_logged_.load(std::memory_order_relaxed),
            backwalk_sent_.load(std::memory_order_relaxed)
        };
    }

    RecursiveProber(const std::string& ini_path, RateLimiter& rate_limiter)
        : handle(nullptr), if_index(0), send_fd(-1), rate_limiter_(rate_limiter) {
        log_file.open("result.txt", std::ios::out | std::ios::app);
        if (!log_file.is_open()) {
            std::abort();
        }
        boost::property_tree::ptree pt;
        boost::property_tree::ini_parser::read_ini(ini_path, pt);
        std::string if_name = pt.get<std::string>("Network.if_name");
        char errbuf[PCAP_ERRBUF_SIZE];
        handle = pcap_open_live(if_name.c_str(), BUFSIZ, 1, 1000, errbuf);
        if (!handle) std::abort();
        if (pcap_compile(handle, &fp, 
                        "ip6 proto ipv6-icmp and (icmp6[0] == 1 or icmp6[0] == 3)",
                         0, PCAP_NETMASK_UNKNOWN) != 0)
            std::abort();
        filter_compiled_ = true;
        if (pcap_setfilter(handle, &fp) != 0)
            std::abort();

        send_fd = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_IPV6));
        if (send_fd == -1) std::abort();
        shutdown(send_fd, SHUT_RD);

        if_index = if_nametoindex(if_name.c_str());
        if (if_index <= 0) std::abort();

        std::string dst_mac_str = pt.get<std::string>("Network.gw_addr");
        if (!ether_aton_r(dst_mac_str.c_str(), &dst_mac)) std::abort();

        std::string ip6_src_str = pt.get<std::string>("Network.src_addr");
        if (inet_pton(AF_INET6, ip6_src_str.c_str(), &ip6_src) != 1) std::abort();
        memset(&tx_sockaddr, 0, sizeof(struct sockaddr_ll));
        tx_sockaddr.sll_family = AF_PACKET;
        tx_sockaddr.sll_protocol = htons(ETH_P_IPV6);
        tx_sockaddr.sll_halen = ETH_ALEN;
        tx_sockaddr.sll_ifindex = if_index;
        memcpy(tx_sockaddr.sll_addr, &dst_mac, ETH_ALEN);
    }

    ~RecursiveProber() {
        stop();
        if (filter_compiled_) {
            pcap_freecode(&fp);
            filter_compiled_ = false;
        }
        if (handle) {
            pcap_close(handle);
            handle = nullptr;
        }
        if (log_file.is_open()) {
            log_file.close();
        }
        if (send_fd >= 0) {
            close(send_fd);
            send_fd = -1;
        }
    }

    void run() {
        pcap_loop(handle, 0, packet_handler, reinterpret_cast<u_char*>(this));
    }

    std::thread run_async() {
        return std::thread(&RecursiveProber::run, this);
    }

    void stop() {
        if (!stopped_.exchange(true) && handle) {
            pcap_breakloop(handle);
        }
    }
    // 清空记录
    void clear_records() {
        std::lock_guard<std::mutex> lock(record_mutex);
        backwalk_interface_filter.clear();
    }
};

#endif
