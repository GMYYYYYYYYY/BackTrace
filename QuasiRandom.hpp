// QuasiRandomAdaptive.hpp
#ifndef QUASIRANDOM_ADAPTIVE_HPP
#define QUASIRANDOM_ADAPTIVE_HPP

#include <iostream>
#include <string>
#include <cstdint>
#include <cstring>
#include <random>
#include <sstream>
#include <iomanip>
#include <vector>
#include <algorithm>
#include <stdexcept>

struct Prefix {
    uint8_t addr[16];
    int prefix_len;
};

class AdaptiveQuasiRandomGenerator {
private:
    Prefix base_prefix_;
    // 只保留/48子网功能，删除其他子网长度
    uint64_t subnet_counter_;  // 现在用于计数/48子网
    uint64_t max_subnets_current_;  // /48子网的最大数量
    std::mt19937_64 rng_;
    std::uniform_int_distribution<uint64_t> dist_low_;
    std::uniform_int_distribution<uint64_t> dist_high_;
    
    // 位反转函数
    uint64_t bit_reverse(uint64_t value, int bits) const {
        if (bits == 0) return 0;
        
        uint64_t reversed = 0;
        for (int i = 0; i < bits; ++i) {
            reversed = (reversed << 1) | (value & 1);
            value >>= 1;
        }
        return reversed;
    }
    
    // 在IPv6地址的指定位置设置位
    void set_bit_in_address(uint8_t addr[16], int bit_pos, bool is_set) {
        if (bit_pos < 0 || bit_pos >= 128) return;
        
        int byte_idx = bit_pos / 8;
        int bit_idx = 7 - (bit_pos % 8);  // IPv6是大端序
        
        if (is_set) {
            addr[byte_idx] |= (1 << bit_idx);
        } else {
            addr[byte_idx] &= ~(1 << bit_idx);
        }
    }
    
    // 设置多个位
    void set_bits_range(uint8_t addr[16], int start_bit, int num_bits, uint64_t value) {
        for (int i = 0; i < num_bits; ++i) {
            int bit_pos = start_bit + i;
            bool bit_value = (value >> (num_bits - i - 1)) & 1;
            set_bit_in_address(addr, bit_pos, bit_value);
        }
    }
    
    // 生成随机主机部分
    void generate_random_host_part(uint8_t addr[16], int host_start_bit) {
        int host_bits = 128 - host_start_bit;
        
        if (host_bits <= 0) return;
        
        // 生成随机数
        uint64_t random_low = dist_low_(rng_);
        uint64_t random_high = dist_high_(rng_);
        
        if (host_bits > 64) {
            set_bits_range(addr, host_start_bit, 64, random_low);
            set_bits_range(addr, host_start_bit + 64, host_bits - 64, random_high >> (128 - host_bits));
        } else if (host_bits > 0) {
            set_bits_range(addr, host_start_bit, host_bits, random_low >> (64 - host_bits));
        }
    }
    
    // 更新当前最大/48子网数量
    void update_max_subnets() {
        int target_len = 48;  // 固定为/48
        
        if (base_prefix_.prefix_len > target_len) {
            // 前缀长度大于48，只有1个可能的地址（如果前缀完全包含在/48内）
            max_subnets_current_ = 1;
        } else if (base_prefix_.prefix_len == target_len) {
            // 正好是/48前缀
            max_subnets_current_ = 1;
        } else {
            // 前缀长度小于48，计算子网数量
            int subnet_bits = target_len - base_prefix_.prefix_len;
            if (subnet_bits >= 64) {
                max_subnets_current_ = UINT64_MAX;
            } else {
                max_subnets_current_ = 1ULL << subnet_bits;
            }
        }
    }

    // IPv6地址转字符串
    std::string ipv6_to_string(const uint8_t addr[16]) const {
        std::stringstream ss;
        ss << std::hex << std::setfill('0');

        uint16_t segments[8];
        for (int i = 0; i < 8; ++i) {
            segments[i] = (addr[i*2] << 8) | addr[i*2 + 1];
        }

        int longest_start = -1;
        int longest_length = 0;
        int current_start = -1;
        int current_length = 0;
        for (int i = 0; i < 8; ++i) {
            if (segments[i] == 0) {
                current_start = (current_start == -1) ? i : current_start;
                current_length++;
            } else {
                if (current_length > longest_length) {
                    longest_length = current_length;
                    longest_start = current_start;
                }
                current_start = -1;
                current_length = 0;
            }
        }
        if (current_length > longest_length) {
            longest_length = current_length;
            longest_start = current_start;
        }
        // 生成压缩格式字符串
        for (int i = 0; i < 8; ++i) {
            if (i == longest_start && longest_length > 1) {
                ss << "::";
                i += longest_length - 1;  
                if (i >= 7) break; 
            } else {
                ss << std::setw(4) << segments[i];
                if (i < 7 && !(i == longest_start - 1 && longest_length > 1)) {
                    ss << ":";
                }
            }
        }
        
        return ss.str();
    }

    // 生成一个/48子网内的随机地址
    std::string generate_48_subnet_address(uint64_t subnet_index) {
        uint8_t addr[16] = {0};
        memcpy(addr, base_prefix_.addr, 16);

        // 情况1：前缀长度正好是48
        if (base_prefix_.prefix_len == 48) {
            generate_random_host_part(addr, 48);
            return ipv6_to_string(addr);
        }
        
        // 情况2：前缀长度小于48
        if (base_prefix_.prefix_len < 48) {
            int subnet_bits = 48 - base_prefix_.prefix_len;
            if (subnet_bits > 0) {
                uint64_t reversed_id = bit_reverse(subnet_index, subnet_bits);
                set_bits_range(addr, base_prefix_.prefix_len, subnet_bits, reversed_id);
            }
            generate_random_host_part(addr, 48);
            return ipv6_to_string(addr);
        }
        
        // 情况3：前缀长度大于48
        // 这种情况下，前缀本身就在一个/48子网内
        generate_random_host_part(addr, base_prefix_.prefix_len);
        return "Invalid Prefix Length";
    }

public:
    // 构造函数
    AdaptiveQuasiRandomGenerator(const Prefix& base_prefix, uint64_t seed = 0)
        : base_prefix_(base_prefix),
          subnet_counter_(0) {
        // 校验前缀长度有效性
        if (base_prefix.prefix_len < 0 || base_prefix.prefix_len > 128) {
            throw std::invalid_argument("前缀长度必须在0-128之间");
        }
        
        // 初始化随机数生成器
        rng_ = std::mt19937_64(seed ? seed : std::random_device{}());
        dist_low_ = std::uniform_int_distribution<uint64_t>(0, UINT64_MAX);
        dist_high_ = std::uniform_int_distribution<uint64_t>(0, UINT64_MAX);
        
        // 初始化/48子网的最大数量
        update_max_subnets();
    }
    
    // 获取当前子网长度（固定返回48）
    int get_current_subnet_length() const {
        return 48;
    }
    
    // 获取所有可能的子网长度（只包含48）
    std::vector<int> get_possible_subnet_lengths() const {
        return std::vector<int>{48};
    }
    
    // 重置生成器状态
    void reset() {
        subnet_counter_ = 0;
    }
    
    // 生成下一个随机地址（从/48子网中）
    std::string generate_next_random_address() {
        if (subnet_counter_ >= max_subnets_current_) {
            return "";  // 所有/48子网都已处理
        }

        std::string addr = generate_48_subnet_address(subnet_counter_);
        subnet_counter_++;
        return addr;
    }
    
    // 获取剩余/48子网数量
    uint64_t get_remaining_48_subnets() const {
        if (subnet_counter_ >= max_subnets_current_) {
            return 0;
        }
        return max_subnets_current_ - subnet_counter_;
    }
    
    // 获取总/48子网数量
    uint64_t get_total_48_subnets() const {
        return max_subnets_current_;
    }
    
    // 获取已处理的/48子网数量
    uint64_t get_processed_48_subnets() const {
        return subnet_counter_;
    }
};

#endif // QUASIRANDOM_ADAPTIVE_HPP