#ifndef RECEIVE_HPP
#define RECEIVE_HPP
#include <iostream>
#include <string>
#include <iomanip>
#include <thread>
#include <atomic>
#include <fstream>
#include <cstring>
#include <unordered_set>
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

// IPv6地址的哈希函数
struct in6_addr_hash {
    size_t operator()(const in6_addr& addr) const {
        size_t seed = 0;
        boost::hash_range(seed, addr.s6_addr, addr.s6_addr + 16);
        return seed;
    }
};

// IPv6地址的比较函数
struct in6_addr_equal {
    bool operator()(const in6_addr& a, const in6_addr& b) const {
        return memcmp(&a, &b, sizeof(in6_addr)) == 0;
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

    std::ofstream log_file;
    std::mutex log_mutex;
    std::mutex send_mutex;
    std::mutex record_mutex; 

    // 全局记录：所有目标地址路径上出现过的源地址
    std::unordered_set<in6_addr, in6_addr_hash, in6_addr_equal> global_src_records;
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
        sum += ntohs(ip6h->ip6_nxt);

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

        sendto(send_fd, tx_buf,
               sizeof(struct ip6_hdr) + sizeof(struct icmp6_hdr),
               0, (struct sockaddr*)&tx_sockaddr, sizeof(tx_sockaddr));
    }

    // 记录源地址到全局集合和对应目标地址的路径中
    void record_src_addr(const struct in6_addr& target_addr, const struct in6_addr& src_addr) {
        std::lock_guard<std::mutex> lock(record_mutex);
        // 添加到全局源地址记录
        global_src_records.insert(src_addr);
    }

    // 检查是否应该继续对当前目标地址进行递归探测
    bool should_continue_probing(const struct in6_addr& target_addr, const struct in6_addr& src_addr) {
        std::lock_guard<std::mutex> lock(record_mutex);
        if (global_src_records.find(src_addr) != global_src_records.end()) {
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
        struct in6_addr src_addr = IN6ADDR_ANY_INIT;
        struct in6_addr target_addr = IN6ADDR_ANY_INIT;
        char src_str[INET6_ADDRSTRLEN] = {0};
        char target_str[INET6_ADDRSTRLEN] = {0};
        PacketHandlerCleaner cleaner;
        cleaner.set_addresses(&src_addr, &target_addr);
        cleaner.set_strings(src_str, target_str);
        auto* recv_ip6h = (struct ip6_hdr*)(pkt_data + sizeof(struct ethhdr));
        auto* recv_icmp6h = (struct icmp6_hdr*)(recv_ip6h + 1);
        if (pkt_header->caplen < MIN_CAP_LEN)
            return;

        auto* send_ip6h = (struct ip6_hdr*)(recv_icmp6h + 1);
        auto* send_icmp6h = (struct icmp6_hdr*)(send_ip6h + 1);

        if (check_modificaton(send_ip6h, send_icmp6h))
            return;

        std::memcpy(&src_addr, &recv_ip6h->ip6_src, sizeof(struct in6_addr));
        std::memcpy(&target_addr, &send_ip6h->ip6_dst, sizeof(struct in6_addr));
        uint8_t current_icmp_id = send_icmp6h->icmp6_id; // 保存当前icmp->id值
        inet_ntop(AF_INET6, &src_addr, src_str, sizeof(src_str));
        inet_ntop(AF_INET6, &target_addr, target_str, sizeof(target_str));

        std::ostringstream log_oss;
        log_oss << "目标地址: " << target_str
                << " | 源地址: " << src_str
                << " | TTL: " << static_cast<int>(current_icmp_id);
        prober->write_log(log_oss.str());
        bool should_continue = prober->should_continue_probing(target_addr, src_addr);
        prober->record_src_addr(target_addr, src_addr);
        if (!should_continue) {
            std::ostringstream stop_oss;
            stop_oss << "停止探测 - 目标地址: " << target_str 
                     << " 的中间路由器: " << src_str 
                     << " 已在其他路径中出现过，路径共享";
            prober->write_log(stop_oss.str());
            return;
        }

        // 根据icmp->id是否为255，执行不同逻辑
        if (current_icmp_id == 255) {
            // icmp->id=255时，解析内层TTL值，计算差值作为新的icmp->id发送
            uint8_t inner_ttl = send_ip6h->ip6_hlim; // 内层包的TTL值
            uint8_t id_diff = static_cast<uint8_t>(abs(static_cast<int>(current_icmp_id) - static_cast<int>(inner_ttl)));
            if (id_diff > 30) {
            return;
            }
            prober->send_probe(target_addr, id_diff - 1);
        } else {
            // icmp->id不为255时，执行原有TTL递减操作
            if (current_icmp_id > 1) {
                prober->send_probe(target_addr, current_icmp_id - 1);
            }
        }
    }

public:
    RecursiveProber(const std::string& ini_path)
        : handle(nullptr), send_fd(-1), if_index(0){
        log_file.open("result1.txt", std::ios::out | std::ios::app);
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
                        "ip6 proto ipv6-icmp and icmp6[0] <= 4",
                         0, PCAP_NETMASK_UNKNOWN) != 0)
            std::abort();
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
        if (log_file.is_open()) {
            log_file.close();
        }
        if (send_fd >= 0) {
            close(send_fd);
        }
    }

    void run() {
        pcap_loop(handle, 0, packet_handler, reinterpret_cast<u_char*>(this));
    }

    std::thread run_async() {
        return std::thread(&RecursiveProber::run, this);
    }

    void stop() {
        std::this_thread::sleep_for(std::chrono::seconds(10));
        pcap_breakloop(handle);
        std::this_thread::sleep_for(std::chrono::seconds(5));
        pcap_freecode(&fp);
        pcap_close(handle);
        std::this_thread::sleep_for(std::chrono::seconds(5));
    }
    // 清空记录
    void clear_records() {
        std::lock_guard<std::mutex> lock(record_mutex);
        global_src_records.clear();
    }
};

#endif