"""自研授权/控制依赖学习样本——s05：模式开关与身份鉴权（配置条件 vs 授权条件）。

``server_mode`` 是运行模式开关（配置条件），不是身份/权限检查（授权条件）。
模式默认值无法静态确定，敏感操作在模式关闭的分支可达；本分析应记录
runtime-mode 不确定性并保留候选，而不是把模式守卫当作有效鉴权。
"""
import os
from http.server import BaseHTTPRequestHandler

server_mode = True


class MyHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        sp = self.path[1:]
        if sp == "SHUTDOWN THE SERVER":
            if server_mode:
                page = "Server must be killed with SIGTERM."
            else:
                os._exit(0)
