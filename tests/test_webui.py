# pylint: skip-file
# flake8: noqa

import sys

sys.path.append("..")

import time
import threading
import unittest
import os
import requests
from bs4 import BeautifulSoup
from fenjing import webui, const

WEBUI_URL = "http://127.0.0.1:11451"
VULUNSERVER_URL = os.environ.get("VULUNSERVER_ADDR", "http://127.0.0.1:5000")

t = threading.Thread(target=webui.main, kwargs={"open_browser": False})
t.daemon = True
t.start()
time.sleep(0.5)


class TestWebui(unittest.TestCase):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

    def test_index(self):
        resp = requests.get(WEBUI_URL)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("<!DOCTYPE html>", resp.text)

    def test_form_fields(self):
        for path in ["/", "/crack-path", "/crack-json", "/scan"]:
            resp = requests.get(WEBUI_URL + path)
            self.assertEqual(resp.status_code, 200)
            soup = BeautifulSoup(resp.text, "html.parser")
            # 每个下拉框的选项值都要和parse_options使用的枚举一致
            for field, enum in [
                ("detect_mode", const.DetectMode),
                ("environment", const.TemplateEnvironment),
                ("detect_waf_keywords", const.DetectWafKeywords),
            ]:
                values = [
                    option["value"]
                    for option in soup.select(f'select[name="{field}"] option')
                ]
                self.assertEqual(sorted(values), sorted(m.value for m in enum))
                for value in values:
                    options = webui.parse_options({field: value})
                    self.assertEqual(getattr(options, field), enum(value))
            for field in ["waf_keywords", "extra_params"]:
                self.assertIsNotNone(soup.select_one(f'input[name="{field}"]'))
            # crack-path只发GET请求，crack-json带上额外POST参数后JSON请求体会发不出去，
            # 所以这两个页面不提供额外POST参数
            if path in ("/", "/scan"):
                self.assertIsNotNone(soup.select_one('input[name="extra_data"]'))
            else:
                self.assertIsNone(soup.select_one('input[name="extra_data"]'))

    def test_parse_options(self):
        options = webui.parse_options(
            {
                "detect_mode": "fast",
                "environment": "jinja2",
                "replaced_keyword_strategy": "doubletapping",
                "detect_waf_keywords": "fast",
                "waf_keywords": " hacker!!!! , flag，os, ",
                "extra_params": "submit=submit&a=1",
                "extra_data": "b=2",
            }
        )
        self.assertEqual(options.detect_mode, const.DetectMode.FAST)
        self.assertEqual(options.environment, const.TemplateEnvironment.JINJA2)
        self.assertEqual(
            options.replaced_keyword_strategy,
            const.ReplacedKeywordStrategy.DOUBLETAPPING,
        )
        self.assertEqual(options.detect_waf_keywords, const.DetectWafKeywords.FAST)
        self.assertEqual(options.waf_keywords, ("hacker!!!!", "flag", "os"))
        self.assertEqual(options.extra_params_querystr, "submit=submit&a=1")
        self.assertEqual(options.extra_data_querystr, "b=2")

    def test_parse_options_blank(self):
        options = webui.parse_options({"waf_keywords": " , ，", "extra_params": ""})
        self.assertEqual(options.waf_keywords, tuple())
        self.assertIsNone(options.extra_params_querystr)
        self.assertIsNone(options.extra_data_querystr)

    def test_task_requester_extra_params(self):
        options = webui.Options(
            extra_params_querystr="submit=submit&a=1", extra_data_querystr="b=2"
        )
        crack_task = webui.CrackTaskThread(
            url=VULUNSERVER_URL,
            form={"action": "/", "method": "GET", "inputs": {"name"}},
            interval=0.0,
            options=options,
        )
        crack_path_task = webui.CrackPathTaskThread(
            url=VULUNSERVER_URL, interval=0.0, options=options
        )
        crack_json_task = webui.CrackJsonTaskThread(
            url=VULUNSERVER_URL,
            method="POST",
            json_data="{}",
            key="key",
            interval=0.0,
            options=options,
        )
        scan_task = webui.ScanTaskThread(
            url=VULUNSERVER_URL, interval=0.0, options=options
        )
        for task in [crack_task, crack_path_task, crack_json_task, scan_task]:
            self.assertEqual(
                task.requester.extra_params, {"submit": ["submit"], "a": ["1"]}
            )
        for task in [crack_task, scan_task]:
            self.assertEqual(task.requester.extra_data, {"b": ["2"]})
        # crack-path只发GET请求，crack-json的请求体是JSON，这两个任务忽略额外POST参数
        for task in [crack_path_task, crack_json_task]:
            self.assertEqual(task.requester.extra_data, {})

    def wait_for_task(self, task_id, task_type, max_time=60):
        start_time = time.perf_counter()
        while True:
            time.sleep(0.2)
            resp = requests.post(
                WEBUI_URL + "/watchTask",
                data={
                    "taskid": task_id,
                },
            )
            resp_data = resp.json()
            self.assertEqual(resp_data["code"], const.APICODE_OK)
            if resp_data["done"]:
                if task_type == "crack":
                    self.assertTrue(resp_data["success"])
                break
            self.assertLessEqual(time.perf_counter() - start_time, max_time)

    def general_task_test(self, request_data):
        resp = requests.post(WEBUI_URL + "/createTask", data=request_data)
        resp_data = resp.json()
        self.assertEqual(resp_data["code"], const.APICODE_OK)
        task_id = resp_data["taskid"]
        self.wait_for_task(task_id, "crack")

        resp = requests.post(
            WEBUI_URL + "/createTask",
            data={
                "type": "interactive",
                "last_task_id": task_id,
                "cmd": "echo test  webui",
            },
        )
        resp_data = resp.json()
        self.assertEqual(resp_data["code"], const.APICODE_OK)
        task_id = resp_data["taskid"]
        self.wait_for_task(task_id, "interact")

        resp = requests.post(
            WEBUI_URL + "/watchTask",
            data={
                "taskid": task_id,
            },
        )
        resp_data = resp.json()
        self.assertEqual(resp_data["code"], const.APICODE_OK)
        messages = resp_data["messages"]

        is_cmd_executed = any("test webui" in msg for msg in messages)
        self.assertTrue(is_cmd_executed)

    def test_crack(self):
        self.general_task_test(
            {
                "type": "crack",
                "url": VULUNSERVER_URL,
                "inputs": "name",
                "method": "GET",
                "action": "/",
                "interval": "0.02",
            }
        )

    def test_scan(self):
        self.general_task_test(
            {
                "type": "scan",
                "url": VULUNSERVER_URL,
                "interval": "0.02",
            }
        )

    def test_crack_path(self):
        self.general_task_test(
            {
                "type": "crack-path",
                "url": VULUNSERVER_URL + "/crackpath/",
                "interval": "0.02",
            }
        )

    def test_crack_path_extra_params(self):
        self.general_task_test(
            {
                "type": "crack-path",
                "url": VULUNSERVER_URL + "/crackpath-extra/",
                "interval": "0.02",
                "extra_params": "debug=1",
            }
        )

    def test_crack_json(self):
        self.general_task_test(
            {
                "type": "crack-json",
                "url": VULUNSERVER_URL + "/crackjson",
                "json_data": '{"name": "admin", "age": 24, "msg": "test"}',
                "key": "msg",
                "method": "POST",
                "interval": "0.02",
            }
        )
