#include "receive.hpp"
#include "send.hpp"
#include <thread>
#include <chrono>
#include <iostream> 

int main(int argc, char* argv[]) {
    if (argc != 2) {
        std::cerr << "Usage: " << argv[0] << " <config.ini>" << std::endl;
        return 1;
    }
    RecursiveProber prober(argv[1]);
    // 启动接收线程
    std::thread rx_thread = std::move(prober.run_async());
    // 等待接收线程就绪
    std::this_thread::sleep_for(std::chrono::seconds(1));
    
    // 启动发送线程
    std::thread tx_thread([&]() {
        PacketSender sender(argv[1]);
        sender.run();  
        std::cout << "发送线程已完成所有包发送" << std::endl;
    });
    
    // 等待11天
    std::cout << "发送线程已启动，将等待11天后结束程序..." << std::endl;
    std::this_thread::sleep_for(std::chrono::hours(264));  
    
    // 停止接收线程并释放资源
    prober.stop();
    // 等待发送线程和接收线程完全退出
    if (tx_thread.joinable()) {
        tx_thread.join();
    }
    if (rx_thread.joinable()) {
        rx_thread.join();
    }

    std::cout << "11天等待结束，程序退出" << std::endl;
    return 0;
}