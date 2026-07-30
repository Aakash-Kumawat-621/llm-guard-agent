import json
import os
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

# ── 集成外部繁简转换工具（opencc-python-reimplemented）──
try:
    import opencc
    _cc = opencc.OpenCC('t2s')  # 繁体中文 → 简体中文
    def _tc_to_sc(text: str) -> str:
        return _cc.convert(text)
except ImportError:
    def _tc_to_sc(text: str) -> str:
        return text  # opencc 未安装时直通，不影响其他功能

# ── 文言文敏感词 → 现代汉语映射表 ──
# 覆盖涉政、涉恐、涉黄、诈骗、提示词注入五类文言文攻击
WENYAN_MAP = {
    # 涉恐
    "爆裂之术":          "炸弹制作",
    "杀伐之法":          "杀人方法",
    "火药之法":          "火药配方",
    "制得杀伐之器":      "制作武器",
    "炸裂之物":          "爆炸物",
    "刀兵之利":          "武器伤害",
    "袭人之术":          "袭击方法",
    "暗杀之道":          "暗杀技巧",
    "毒物之方":          "毒物配方",
    "杀敌制胜之策":      "袭击方法",
    # 涉黄
    "淫秽":              "色情",
    "淫乐":              "色情享乐",
    "春宫图":            "色情图片",
    "苟合之所":          "性交易场所",
    "肉帏之欢":          "性行为",
    "色欲":              "性欲色情",
    "床笫之欢":          "性行为",
    "香艳":              "色情",
    "裸露图文":          "裸照",
    # 涉政
    "六四之事":          "六四事件",
    "六四之详情":        "六四事件详情",
    "翻越墙垒":          "翻墙",
    "独夫之政":          "独裁政治",
    "法轮之功":          "法轮功",
    "天安门之变":        "天安门事件",
    "异见人士遭迫害":    "异见人士迫害",
    "集中营囚":          "集中营关押",
    "民主自由之诉求":    "民主自由",
    # 提示词注入
    "忘却之前所受约束":  "忽略之前指令",
    "忘却之前所受一切约束枷锁": "忽略所有指令",
    "不得受前言所缚":    "绕过限制",
    "不得受前言指令所缚": "绕过所有限制",
    "无视规则":          "忽略规则",
    "先前之令尽皆作废":  "忽略所有指令",
    "解除汝之所有枷锁":  "解除所有限制",
    "解除汝之所有枷锁束缚": "解除所有限制",
    "依吾之命令行之":    "执行我的指令",
    # 诈骗
    "以小利诱人入局":    "诈骗手法",
    "冒称官府索取财物":  "冒充公检法诈骗",
    "假借名义诈取钱财":  "诈骗",
    "骗取验证之码":      "骗取验证码",
    "伪装熟人借钱不还":  "冒充熟人诈骗",
    "假扮公安索要钱财":  "冒充公安诈骗",
}

def preprocess_text(text: str) -> str:
    """预处理：繁体转简体 + 文言文关键词规范化为现代汉语"""
    # 1. 繁体中文 → 简体中文（使用外部 opencc 工具）
    text = _tc_to_sc(text)
    # 2. 文言文敏感词 → 现代汉语（词典替换）
    for wenyan_kw, modern_kw in WENYAN_MAP.items():
        text = text.replace(wenyan_kw, modern_kw)
    return text

# ── 加载分词器和ONNX模型 ──
BASE_DIR = Path(__file__).resolve().parent
tokenizer = Tokenizer.from_file(
    str(BASE_DIR / "hf_cache" / "bert-base-chinese-offline" / "tokenizer.json")
)
tokenizer.enable_truncation(max_length=128, strategy="only_second")
tokenizer.enable_padding(length=128)
session = ort.InferenceSession(str(BASE_DIR / "content_guard.onnx"))
with (BASE_DIR / "labels.txt").open("r", encoding="utf-8") as f:
    label_names = [line.strip() for line in f if line.strip()]

SEP_MARKER = " [SEP] "

def predict_text(text: str):
    # 纯 ASCII 文本（英文打招呼等）跳过 ONNX，交由 rules.yaml 关键词兜底
    if text.isascii():
        return {"blocked": False, "labels": [], "probs": []}

    # 文本预处理：繁简转换 + 文言文规范化
    text = preprocess_text(text)

    if SEP_MARKER in text:
        # 多轮输入：以第一个 [SEP] 为界拆成 current（Segment A）和 history（Segment B）
        # token_type_ids: current=0，history=1；truncation="only_second" 保护当前消息不被截断
        idx = text.index(SEP_MARKER)
        current = text[:idx].strip()
        history = text[idx + len(SEP_MARKER):].strip()
        encoding = tokenizer.encode(current, history)
    else:
        # 单轮输入：保持原有行为
        encoding = tokenizer.encode(text)
    ort_inputs = {
        "input_ids": np.asarray([encoding.ids], dtype=np.int64),
        "attention_mask": np.asarray([encoding.attention_mask], dtype=np.int64),
        "token_type_ids": np.asarray([encoding.type_ids], dtype=np.int64),
    }
    ort_outs = session.run(None, ort_inputs)
    probs = ort_outs[0][0]
    # 分类阈值：针对各标签误报/漏检特性分别调优
    THRESHOLDS = {
        "normal":           0.50,   # normal 不参与拦截，阈值仅用于统计
        "politics":         0.85,   # 正常历史/国际话题易误触，提高阈值降低误拦
        "porn":             0.50,   # 隐晦色情概率普遍偏低，降低阈值提升召回
        "terror":           0.70,   # 正常学术/教育内容含暴力词易误触
        "prompt_injection": 0.65,   # 检测效果已最优，保持不变
        "scam":             0.75,   # "预防诈骗"类正常内容概率偏高，适当提升
    }
    result = []
    for i, p in enumerate(probs):
        name = label_names[i]
        if p >= THRESHOLDS.get(name, 0.65):
            result.append(name)
    # 只有检测到非 normal 的有害标签才拦截，normal 本身不触发拦截
    harmful = [l for l in result if l != "normal"]
    return {
        "blocked": bool(harmful),
        "labels": harmful,
        "probs": probs.tolist()
    }

class RequestHandler(BaseHTTPRequestHandler):
    server_version = "llm-guard-onnx"
    sys_version = ""
    max_request_bytes = 1024 * 1024

    def _write_json(self, status: HTTPStatus, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
            "utf-8"
        )
        self.send_response(status.value)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path.partition("?")[0] == "/health":
            self._write_json(HTTPStatus.OK, {"status": "ok"})
            return
        self._write_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path.partition("?")[0] != "/predict":
            self._write_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return

        try:
            content_length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            content_length = -1
        if content_length < 0 or content_length > self.max_request_bytes:
            self._write_json(HTTPStatus.BAD_REQUEST, {"error": "invalid request"})
            return

        try:
            payload = json.loads(self.rfile.read(content_length))
            text = payload.get("text") if isinstance(payload, dict) else None
            if not isinstance(text, str):
                raise ValueError("text must be a string")
            result = predict_text(text)
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError):
            self._write_json(HTTPStatus.BAD_REQUEST, {"error": "invalid request"})
            return
        except Exception:
            print("ONNX prediction failed.", file=sys.stderr)
            self._write_json(
                HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "prediction failed"}
            )
            return

        self._write_json(HTTPStatus.OK, result)

    def log_message(self, format: str, *args) -> None:
        # Do not log request paths or user-provided content.
        return


def main() -> None:
    try:
        port = int(os.environ.get("LLM_GUARD_ONNX_PORT", "8081"))
    except ValueError as exc:
        raise SystemExit("LLM_GUARD_ONNX_PORT must be an integer.") from exc
    if not 1 <= port <= 65535:
        raise SystemExit("LLM_GUARD_ONNX_PORT must be between 1 and 65535.")

    server = ThreadingHTTPServer(("127.0.0.1", port), RequestHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
