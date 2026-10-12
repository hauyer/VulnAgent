"""自研授权/控制依赖学习样本——s03：页面隐藏按钮、后端操作仍可达（正例）。

``firstClient`` 只控制首页是否渲染 Shutdown 链接（展示逻辑），并不拦截
对敏感操作的请求；后端 ``os._exit`` 仍对任意请求可达。
"""
import os
from http.server import BaseHTTPRequestHandler

firstClient = True


class MyHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        global firstClient
        sp = self.path[1:]
        if sp == "SHUTDOWN THE SERVER":
            if firstClient:
                page = "<a href='/SHUTDOWN THE SERVER'>shutdown</a>"
            else:
                page = "index without button"
            os._exit(0)
