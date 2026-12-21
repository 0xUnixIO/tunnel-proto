# 更新记录

## 未发布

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
