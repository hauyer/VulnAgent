"""自研授权/控制依赖学习样本——s02：操作前有效拒绝未授权用户（安全对照/反例）。

管理员校验在敏感操作之前且以 return 阻断，未授权路径不可达敏感操作。
"""
import os
from http.server import BaseHTTPRequestHandler


class MyHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if not self._is_admin():
            self.send_error(403)
            return
        os._exit(0)

    def _is_admin(self):
        return "X-Admin" in self.headers
