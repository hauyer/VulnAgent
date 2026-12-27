"""自研授权/控制依赖学习样本——s04：检查顺序（操作前校验 vs 操作后记录）。

GoodHandler 在操作前校验管理员（阻断型）——安全；
BadHandler 先执行敏感操作、后记录/检查——鉴权检查顺序错误，正例。
"""
import os
from http.server import BaseHTTPRequestHandler


class GoodHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if not self.is_admin:
            return
        os._exit(0)


class BadHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        os._exit(0)
        if not self.is_admin:
            self.send_error(403)
