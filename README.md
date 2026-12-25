# BackTrace

`BackTrace` 是一个运行于 Linux 的 IPv6 拓扑探测原型。程序通过原始二层套接字发送 ICMPv6 Echo Request，并使用 libpcap 捕获 ICMPv6 Destination Unreachable 和 Time Exceeded 响应。在收到初始探测响应后，程序根据被引用报文中的剩余 Hop Limit 向路径前方进行反向探测（Backwalk），同时使用 Bloom Filter 对已发现的路由器接口进行全局去重和早停。

## 工作流程

1. 从 `active_prefixes.txt` 读取 IPv6 前缀。
2. 为每个前缀生成一个随机 IPv6 目标地址。
3. 发送 Hop Limit 和 ICMPv6 Identifier 均为 `255` 的 Echo Request。
4. 捕获 ICMPv6 Destination Unreachable（类型 1）或 Time Exceeded（类型 3）响应。
5. 从响应引用的原始 IPv6 报文中读取剩余 Hop Limit，估算目标距离。
6. 从目标附近开始逐跳减小 Hop Limit，执行 Backwalk。
7. 如果遇到已记录的路由器接口，则停止对应路径的后续探测。
8. 将通过校验的响应追加写入 `result.txt`。

## 运行环境

- Linux（代码使用 `AF_PACKET`、Linux 网络头文件及 libpcap）
- 支持 IPv6 的以太网接口
- C++20 编译器

Ubuntu/Debian 可安装以下依赖：

```bash
sudo apt update
sudo apt install -y g++ libpcap-dev libboost-all-dev
```

## 编译

进入源码目录后执行：

```bash
g++ -O2 -std=c++20 scan.cpp -o scan -lpcap -pthread
```

如果所用Boost版本需要显式链接 `boost_system`，使用：

```bash
g++ -O2 -std=c++20 scan.cpp -o scan -lpcap -lboost_system -pthread
```

## 配置

程序从 INI 文件读取配置。当前 `config.ini` 的结构如下：

```ini
[Network]
src_addr = 240b:4000:d1:1c00:ca3:aa7:6e4b:adfd
gw_addr = 00:16:3e:1c:d5:4f
if_name = eth0

[Option]
prefix_list = active_prefixes.txt
rate = 25000
probes_per_prefix = 1024
```

字段含义：

| 字段 | 含义 |
| --- | --- |
| `Network.src_addr` | 本机探测接口上实际配置的 IPv6 源地址 |
| `Network.gw_addr` | IPv6 下一跳网关的 MAC 地址 |
| `Network.if_name` | 用于发送及抓包的接口名称，例如 `eth0` |
| `Option.prefix_list` | IPv6 前缀列表路径；相对路径以程序启动目录为基准 |
| `Option.rate` | 初始探测和反馈探测共用的全局最大发送速率，单位为包/秒 |
| `Option.probes_per_prefix` | 预留配置项；当前版本尚未读取该字段 |

### 确认本机网络参数

运行前应检查接口、源地址、默认路由及邻居表：

```bash
ip -6 addr show dev eth0
ip -6 route show default
ip -6 route get 2606:4700:4700::1111
ip -6 neigh show dev eth0
```

`src_addr` 必须是当前接口实际拥有的地址。`gw_addr` 必须与默认 IPv6 下一跳在邻居表中的 `lladdr` 一致。邻居状态为 `STALE` 通常不是错误；MAC 地址不匹配则会导致原始二层帧被发送到错误的下一跳。

### 前缀文件

前缀文件每行包含一个 IPv6 CIDR 前缀，例如：

```text
2600:1417:18::/48
2600:1401:d000::/48
2a02:26f0:e300::/48
```

空行以及以 `#` 开头的行会被忽略。当前地址生成器只接受前缀长度不大于 `/48` 的前缀。

## 运行

必须从包含配置文件和前缀文件的目录运行，或者在配置中使用绝对路径：

```bash
cd /path/to/traceroutelCG
sudo ./scan config.ini
```

## 输出格式

当前版本每行包含五个以空格分隔的字段：

```text
<target_ipv6> <responder_ipv6> <probe_hop_limit> <icmpv6_type> <icmpv6_code>
```

示例：

```text
2600:1417:18:0:1234:5678:9abc:def0 2001:db8::1 12 3 0
```

字段说明：

- `target_ipv6`：原始探测目标地址。
- `responder_ipv6`：返回 ICMPv6 报文的接口地址。
- `probe_hop_limit`：发送探测时使用的 Hop Limit；代码将其同时编码在 ICMPv6 Identifier 中。
- `icmpv6_type`：响应类型，当前预期为 1 或 3。
- `icmpv6_code`：对应的 ICMPv6 Code。


## 文件说明

| 文件 | 作用 |
| `scan.cpp` | 主程序，创建发送和接收线程并控制运行时长 |
| `send.hpp` | 读取前缀、生成目标并发送初始 ICMPv6 探测包 |
| `receive.hpp` | 抓取响应、校验报文、记录结果并发起 Backwalk |
| `QuasiRandom.hpp` | IPv6 目标地址生成器 |
| `rate_limiter.hpp` | 发送速率限制器 |
| `random_generator.hpp` | 线性同余选择器辅助实现 |
| `timestamp.hpp` | 时间戳辅助函数 |
| `config.ini` | 网络与运行参数配置 |
| `active_prefixes.txt` | IPv6 前缀输入列表 |
