#include "receive.hpp"
#include "send.hpp"
#include <atomic>
#include <chrono>
#include <csignal>
#include <iostream>
#include <thread>
#include <boost/property_tree/ini_parser.hpp>
#include <boost/property_tree/ptree.hpp>

namespace {
std::atomic<bool> g_stop{false};

void handle_signal(int) {
    g_stop.store(true, std::memory_order_relaxed);
}
}  // namespace

int main(int argc, char* argv[]) {
    if (argc != 2) {
        std::cerr << "Usage: " << argv[0] << " <config.ini>" << std::endl;
        return 1;
    }
    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);

    boost::property_tree::ptree pt;
    boost::property_tree::ini_parser::read_ini(argv[1], pt);
    const uint32_t rate = pt.get<uint32_t>("Option.rate");
    // 全局限速器同时约束初始发送和响应触发的反馈发送。
    RateLimiter rate_limiter(rate);

    RecursiveProber prober(argv[1], rate_limiter);
    // 启动接收线程
    std::thread rx_thread = prober.run_async();
    // 等待接收线程就绪
    std::this_thread::sleep_for(std::chrono::seconds(1));

    PacketSender sender(argv[1], rate_limiter);
    // 启动发送线程
    std::thread tx_thread([&]() {
        sender.run(g_stop);
        std::cout << "发送线程已结束，共发送 Preprobe 包: "
                  << sender.get_sent_packets() << std::endl;
    });

    // 最长运行8小时，支持 Ctrl+C 优雅退出，每5秒打印一次收发统计
    std::cout << "探测已启动" << std::endl;
    const auto start_time = std::chrono::steady_clock::now();
    const auto max_duration = std::chrono::hours(8);
    int tick = 0;
    while (!g_stop.load(std::memory_order_relaxed) &&
           (std::chrono::steady_clock::now() - start_time) < max_duration) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
        if (++tick % 5 == 0) {
            const auto stats = prober.get_stats();
            std::cout << "[统计] Preprobe发包=" << sender.get_sent_packets()
                      << " | Backwalk发包=" << stats.backwalk_sent
                      << " | 抓包=" << stats.rx_total
                      << " (过短=" << stats.rx_short
                      << ", 类型不符=" << stats.rx_bad_type
                      << ", 校验失败=" << stats.rx_bad_hash << ")"
                      << " | 写入result.txt=" << stats.rx_logged << std::endl;
        }
    }

    g_stop.store(true, std::memory_order_relaxed);
    if (tx_thread.joinable()) {
        tx_thread.join();
    }
    // 发送结束后留出短暂窗口接收在途回包，再停止抓包
    std::this_thread::sleep_for(std::chrono::seconds(3));
    prober.stop();
    if (rx_thread.joinable()) {
        rx_thread.join();
    }

    const auto final_stats = prober.get_stats();
    std::cout << "[最终统计] Preprobe发包=" << sender.get_sent_packets()
              << " | Backwalk发包=" << final_stats.backwalk_sent
              << " | 抓包=" << final_stats.rx_total
              << " (过短=" << final_stats.rx_short
              << ", 类型不符=" << final_stats.rx_bad_type
              << ", 校验失败=" << final_stats.rx_bad_hash << ")"
              << " | 写入result.txt=" << final_stats.rx_logged << std::endl;
    return 0;
}