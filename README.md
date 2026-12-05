# -Network-Security-HandsOn-Lab
从零开始的计算机网络抓包分析、TLS解密、Socket造包与Web安全攻防实战笔记
# 🛡️ Network-Security-HandsOn-Lab | 网络协议分析与安全攻防实战

这是一个从零开始、通过真实抓包与本地隔离沙盒实验驱动的计算机网络与信息安全学习仓库。跳过枯燥的纯理论背诵，直接从底层数据包视角拆解现代互联网的运行机制与攻防对抗。

---

## 🗺️ 学习路线与核心模块

### 01. 协议分层解剖与网络排错（Wireshark 实战）
- **七层结构逆向拆解**：从物理层比特流 (`Frame`)、数据链路层 (`Ethernet II / MAC`)、网络层 (`IPv4/IPv6`)、传输层 (`TCP/UDP`) 到应用层 (`HTTP/DNS`) 的完整封包剖析。
- **局域网底层机制与 ARP 欺骗**：抓包分析局域网设备寻址与广播机制，复现 ARP 中间人欺骗与 IP 冲突告警原理。
- **TCP 异常诊断与排错**：通过 `tcp.analysis.flags` 精准定位弱网环境下的丢包重传 (`TCP Retransmission`)、重复确认 (`Dup ACK`) 与虚假重传 (`Spurious Retransmission`)。

### 02. 现代加密通信与隐私防泄漏审计
- **VPN 隧道防泄漏检测**：通过 DNS 查询审计、端点流量集中度 (`Endpoints`) 与 `Client Hello (SNI)` 明文域名检测，验证加密隧道的隐私保护边界。
- **TLSv1.3 / HTTP2 本地解密实验**：在本地配置 `SSLKEYLOGFILE` 环境变量导出对称会话密钥，使用 Wireshark 解密加密网页与 API 接口明文。
- **现代协议演进**：理解 HTTP/3 (`QUIC`) 解决 TCP 队头阻塞的原理，以及 `ECH (Encrypted Client Hello)` 对明文 SNI 的终极隐藏。

### 03. 底层网络编程与自定义造包（Python / Kali Linux）
- **Socket 套接字开发**：手写 TCP 服务端与客户端，抓包验证三次握手与四次挥手状态机。
- **端口雷达与防火墙策略**：使用 `Nmap` 与多线程 Socket 探测开放端口，理解现代防火墙的静默丢弃 (`Silent Drop`) 策略。
- **Scapy 底层帧构造**：在交互式环境中手动拼装 `IP` 与 `TCP` 协议头，自定义标志位 (`SYN/ACK/RST`) 探测目标主机响应指纹。

### 04. Web 安全攻防靶场实验（Kali 隔离环境）
- **SQL 注入与参数化防御**：搭建本地 SQLite 登录靶场，演示字符串拼接注入漏洞及预编译占位符 (`?`) 修复方案。
- **XSS 跨站脚本与 `HttpOnly` 防护**：模拟评论区未转义导致的脚本注入，验证 `HttpOnly` 属性对核心 Session Cookie 的隔离保护效果。
- **会话凭证安全**：分析无状态 Cookie 认证机制、重放攻击风险及 `SameSite` / `Secure` 防御策略。

---

## 💻 核心实验代码片段

### 1. 多线程 TCP 端口存活探测器 (`port_scanner.py`)
```python
import socket

def scan_ports(target_ip, ports):
    print(f"[*] 开始探测目标: {target_ip}")
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.3)
            if s.connect_ex((target_ip, port)) == 0:
                print(f"[+] 发现开放端口: {port}/tcp")

if __name__ == "__main__":
    common_ports = [21, 22, 80, 135, 443, 445, 3306, 3389, 5357, 8080]
    scan_ports("127.0.0.1", common_ports)
```

### 2. XSS 与 `HttpOnly` Cookie 隔离验证靶场 (`xss_lab.py`)
```python
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, unquote

class XSSHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        query = parse_qs(urlparse(self.path).query)
        msg = unquote(query.get('msg', ['Hello World'])[0])
        self.send_response(200)
        self.send_header("Content-type", "text/html; charset=utf-8")
        self.send_header("Set-Cookie", "public_token=User123; Path=/")
        self.send_header("Set-Cookie", "secure_session=MasterKey999; Path=/; HttpOnly")
        self.end_headers()
        html = f"<html><body><h3>评论展示：</h3><p>{msg}</p ></body></html>"
        self.wfile.write(html.encode('utf-8'))

if __name__ == "__main__":
    print("靶场运行于 http://127.0.0.1:8081")
    HTTPServer(('127.0.0.1', 8081), XSSHandler).serve_forever()
```

---

## ⚠️ 免责声明
本仓库所有代码与实验记录均在本地完全隔离的虚拟机沙盒 (`Host-Only`) 环境下完成，仅用于计算机网络原理学习与安全防御研究，严禁用于任何未经授权的网络测试。
