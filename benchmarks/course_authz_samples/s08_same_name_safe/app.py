"""自研授权/控制依赖学习样本——s08：同名安全函数（防止关键词误报/反例）。

``shutdown`` / ``remove`` 只是无害的函数名，没有调用任何敏感操作；
仅凭名称关键词不得产出候选。
"""
from http.server import BaseHTTPRequestHandler


def shutdown(label):
    return label


def remove(item):
    return item * 2


class MyHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        sp = self.path[1:]
        return shutdown(sp) + remove(sp)
