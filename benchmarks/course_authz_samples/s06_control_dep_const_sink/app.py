"""自研授权/控制依赖学习样本——s06：输入决定分支、sink 参数为常量（正例）。

敏感操作的实参是常量（``"/srv/data/all.db"``），纯数据流污点规则会漏掉；
控制依赖（输入 ``sp`` 决定是否执行删除）是这里的关键证据。
"""
import os
from http.server import BaseHTTPRequestHandler


class MyHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        sp = self.path[1:]
        if sp == "delete-all":
            os.remove("/srv/data/all.db")
