#!/usr/bin/env python3

# socket 用来建立最普通的 TCP 连接，T3 协议基于 TCP 协议。
import socket


def t3_handshake(host, port):
    # 连接 WebLogic 的默认 T3 端口。
    with socket.create_connection((host, port), timeout=10) as sock:
        # 这几行是最小 T3 握手，不包含后续远程调用或序列化对象。这里 12.2.1 是使用的 T3 协议版本。
        request = (
            "t3 12.2.1\n"
            "AS:255\n"
            "HL:19\n"
            "MS:10000000\n"
            "\n"
        )

        # 发送握手后，服务端会返回 HELO 等握手响应信息。
        sock.sendall(request.encode("ascii"))
        response = sock.recv(4096)

        # errors="replace" 只用于让二进制响应可以安全打印。
        response_text = response.decode("ascii", errors="replace")
        print("T3 握手成功，服务端返回：")
        print(response_text)


if __name__ == "__main__":
    # 这里只验证 T3 能否建立连接，不发送消息。
    t3_handshake("127.0.0.1", 7001)