 net_radar.py
import socket
import subprocess
import platform
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

# 常见高危与核心服务端口字典
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 80: "HTTP", 135: "RPC",
    139: "NetBIOS", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
    3389: "RDP远程桌面", 5357: "WSDAPI", 7897: "Proxy代理", 8080: "HTTP-Alt"
}

def check_host(ip):
    """快速探测主机是否在线（跨平台 Ping）"""
    param = "-n" if platform.system().lower() == "windows" else "-c"
    timeout_param = "-w" if platform.system().lower() == "windows" else "-W"
    cmd = ["ping", param, "1", timeout_param, "1", ip]
    res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return ip if res.returncode == 0 else None

def scan_port(ip, port):
    """探测单个 TCP 端口是否开放"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        if s.connect_ex((ip, port)) == 0:
            return port, COMMON_PORTS.get(port, "Unknown")
    return None

def run_radar(subnet_prefix="192.168.56"):
    print(f"🚀 启动高速多线程网络雷达，目标网段: {subnet_prefix}.1 ~ 254 ...")
    start_time = datetime.now()
    
    # 1. 100 线程并发扫全网存活主机
    ips = [f"{subnet_prefix}.{i}" for i in range(1, 255)]
    with ThreadPoolExecutor(max_workers=100) as executor:
        alive_hosts = [ip for ip in executor.map(check_host, ips) if ip]
    
    # 补充默认网关（防某些 Windows 禁 Ping 漏掉）
    gateway = f"{subnet_prefix}.1"
    if gateway not in alive_hosts:
        alive_hosts.insert(0, gateway)

    print(f"✅ 存活主机探测完成，共发现 {len(alive_hosts)} 个活跃节点: {alive_hosts}\n")
    
    # 2. 对每个在线主机并发扫描端口并生成报告
    report_lines = [
        f"# 📡 局域网安全测绘雷达报告",
        f"- **扫描时间**: {start_time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **目标网段**: `{subnet_prefix}.0/24`",
        f"- **耗时**: {(datetime.now() - start_time).total_seconds():.2f} 秒\n",
        "| 目标 IP 地址 | 开放端口 | 识别服务类型 |",
        "| :--- | :--- | :--- |"
    ]

    for host in alive_hosts:
        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(scan_port, host, p) for p in COMMON_PORTS.keys()]
            open_ports = [f.result() for f in futures if f.result()]
        
        if open_ports:
            for port, service in open_ports:
                print(f"[+] {host:<15} -> 开放端口 {port}/tcp ({service})")
                report_lines.append(f"| `{host}` | **{port}/tcp** | {service} |")
        else:
            print(f"[-] {host:<15} -> 未发现常见开放端口（防火墙已拦截）")
            report_lines.append(f"| `{host}` | 无 | 防火墙严格过滤 |")

    with open("scan_report.md", "w", encoding="utf-8") as f:
        f.write("\n".join(report_lines))
    print("\n📄 测绘完成！已自动生成 Markdown 报告: scan_report.md")

if __name__ == "__main__":
    # 默认扫描你 VirtualBox 的 Host-Only 隔离网段
    run_radar("192.168.56")
