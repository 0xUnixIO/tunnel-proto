# 更新记录

## 0.3.1

修正：

- AnyTLS、Nyx：写到一半被取消（比如下载中途关掉一条流）不再弄坏整条连接。没写完的部分由下一次写入补完，同一连接上的其他流不受影响。

新增：

- `anytls::FrameWriter`：多条流共用连接时可以安全取消的写端，客户端也能用。

## 0.3.0

新增：

- Tsubasa 会话可以承载 UDP：`TsubasaMux::open_udp`、`accept_udp`，类型 `tsubasa::stream::TsubasaUdp`。数据报随流发送（做法同 RFC 9221）：受同一份速率控制，不重传、不排序。服务端需要 0.3.0 以上，更老的会很快把流关掉。
- `TsubasaClient::connect_with_sockets`：用调用方准备好的套接字建连。
- `TsubasaMux::idle`；有流开着时客户端自动保活，40 秒没有回音判定断开。
- 每个协议一个 cargo 功能（`anytls`、`nyx`、`ss`、`tailscale`、`tsubasa`），默认全开。

改动：

- `TsubasaClient::connect` 等后量子密钥交换完成再返回，之前马上发的数据会丢。
- 定时器精度粗的系统（Windows 约 15.6 ms）上，发送速度不再被定时器限住。
- iOS 上流的收发缓冲收小，网络扩展只有 50 MB 内存。

## 0.2.4

重写 `tsubasa::stream` 的可靠流层。接口和帧格式不变，能与老版本混用；老版本作发送方时，下面的卡死和数据错乱仍在，两端都要升级。

修正：

- 发送队列满（约 0.5 MB）后写入方再也不被唤醒，或同一段数据发两遍。现在写不下时不收任何字节，腾出空间后唤醒。
- 流的结束标记从不被确认，每条关掉的流都一直重传到会话结束；关掉的流也从不清理。
- 一个会话的应用来不及收，会卡住同一端口的所有会话。现在丢包，由流层重传。
- 应用放掉 `TsubasaClient` 后，后台任务和套接字不释放。
- 把还在路上的包算成丢包，冗余包因此发得过多。

新增：

- 按实测速率和时延控制发送量，冗余包计入限速，线路排队时不加冗余；重传时限随时延变化。
- 选择确认和接收窗口，确认合并发送。
- 每条流、每个会话的收发缓冲都有上限；套接字缓冲调到 4 MB（受系统上限限制）。
- `TsubasaMux::is_closed`、`TsubasaMux::stats`。会话 30 秒没有回音时判定断开，`open_stream` 返回错误。

## 0.2.2

修正：

- `tsubasa::session::TsubasaServer` 丢弃后停掉收包任务和全部会话（会话流的 `recv` 返回 `None`），应用放掉手里的会话流后监听端口随即释放。之前后台任务永不退出，端口一直被占着、旧 PSK 照样能握手，换密钥只能重启进程。

## 0.2.1

修正：

- `ss::Server::decode_udp`、`ss::UdpClient::decode`：缓冲区没按 8 字节对齐时（比如前面去掉了一段 PROXY 头），先拷到对齐的临时区再解密。shadowsocks crate 解包时把包开头 8 字节直接当 `u64` 读，没对齐属于未定义行为，调试版会直接崩。

## 0.2.0

不兼容的改动：

- `addr::Host::Domain` 改为装 `addr::Domain`。域名只能经 `Domain::new` 构造，非空、不超过 255 字节、不含空白和控制字符，编码时不会再被截断。
- `addr::Target::domain` 返回 `io::Result`，域名不合法时报错。

新增：

- `anytls::AUTH_LEN`、`anytls::password_hash`：AnyTLS 认证头的长度和密码哈希。
- `anytls::server::parse_auth`、`anytls::server::skip_padding`：服务端拆认证头、跳过随后的填充。
- `uot::MAX_IP_HEADER`：来源是 IP 时 UoT 包头的最大长度，方便给包头预留位置。

修正：

- `anytls::server::StreamWriter::send_prefixed` 在数据超过一帧上限（65535 字节）时拆成多帧发出。之前帧头里的长度会被截断，客户端读错位后整条连接作废。

## 0.1.0

首个版本：AnyTLS v2 服务端会话、Shadowsocks 2022 服务端与客户端、UoT、SOCKS 风格地址。
