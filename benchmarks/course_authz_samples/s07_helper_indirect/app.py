"""自研授权/控制依赖学习样本——s07：入口经辅助函数调用敏感操作（跨函数路径）。

handler 调用辅助函数 ``shutdown_server``，敏感操作在辅助函数体内；
有界分析（一层 helper 间接调用）应把缺陷定位到真实操作行，
入口仍指向 HTTP handler。
"""
import os
from http.server import BaseHTTPRequestHandler


def shutdown_server():
    os._exit(0)


class MyHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        sp = self.path[1:]
        if sp == "SHUTDOWN THE SERVER":
            shutdown_server()
