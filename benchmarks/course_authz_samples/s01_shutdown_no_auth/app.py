"""自研授权/控制依赖学习样本——s01：管理操作无鉴权（正例）。

HTTP handler 直接响应请求路径，敏感操作（进程终止）无任何鉴权检查。
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer


class MyHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        sp = self.path[1:]
        if sp == "SHUTDOWN THE SERVER":
            os._exit(0)
