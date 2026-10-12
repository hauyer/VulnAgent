"""自研授权/控制依赖学习样本——s09：注册信息不明/动态派发（输出不确定）。

请求路径经 ``getattr`` 动态派发，无法静态解析目标函数与敏感操作；
分析应输出不确定性而不是硬造一个看似正确的候选。
"""
from http.server import BaseHTTPRequestHandler


class MyHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        dispatch = getattr(self, self.path[1:])
        return dispatch()
