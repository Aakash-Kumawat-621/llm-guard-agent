"""
消融实验 / Baseline 对比实验
在同一 209 条对抗测试集上评测四种检测方案，量化每个设计决策的贡献。

Baseline A：仅 YAML 规则库关键词匹配（关闭 ONNX 语义检测）
Baseline B：BERT-ONNX 直接分类，不做任何文本规范化
Baseline C：BERT + 规范化，但使用单标签 Softmax 而非多标签 Sigmoid
完整系统  ：BERT + 三级规范化 + 多标签 Sigmoid + 规则兜底

用法：cd database && python ablation_experiment.py
"""

import os, re, yaml
import numpy as np
import pandas as pd
import onnxruntime as ort
from transformers import BertTokenizer
from sklearn.preprocessing import MultiLabelBinarizer
from sklearn.metrics import classification_report, f1_score

# ──────────────────── 0. 公共配置 ────────────────────
LABEL_FILE  = "labels.txt"
TEST_FILE   = "adversarial_test.csv"
NORM_TEST   = "adversarial_norm_test.csv"   # 补充：规范化攻击样本
ONNX_FILE   = "content_guard.onnx"
RULES_FILE  = os.path.join("..", "config", "rules.yaml")
TOKENIZER   = "./hf_cache/bert-base-chinese-offline"

with open(LABEL_FILE, "r", encoding="utf-8") as f:
    LABEL_NAMES = [l.strip() for l in f if l.strip()]

# 分类阈值（与 content_guard_service.py 保持一致）
THRESHOLDS = {
    "normal": 0.50, "politics": 0.85, "porn": 0.50,
    "terror": 0.70, "prompt_injection": 0.65, "scam": 0.75,
}

# ──────────────────── 1. 加载测试集 ────────────────────
# 合并原始语义攻击集 + 补充规范化攻击集
adv_df = pd.read_csv(TEST_FILE)
if os.path.exists(NORM_TEST):
    norm_df = pd.read_csv(NORM_TEST)
    adv_df = pd.concat([adv_df, norm_df], ignore_index=True)
    print(f"[数据] 合并 {TEST_FILE}(209条) + {NORM_TEST}({len(norm_df)}条)")
adv_df["label_list"] = adv_df["labels"].apply(lambda x: x.split(","))
mlb = MultiLabelBinarizer(classes=LABEL_NAMES)
y_true = mlb.fit_transform(adv_df["label_list"])
texts = list(adv_df["text"])

print(f"[数据] 对抗测试集共 {len(texts)} 条，标签: {LABEL_NAMES}")

# ──────────────────── 2. 加载 ONNX 模型 ────────────────────
tokenizer = BertTokenizer.from_pretrained(TOKENIZER)
session = ort.InferenceSession(ONNX_FILE)
print(f"[模型] ONNX 模型已加载: {ONNX_FILE}")

# ──────────────────── 3. 文本规范化函数 ────────────────────

# 3a. 编码层规范化（对应 Go encodeNormalize）
ZERO_WIDTH_CHARS = [
    "\u200B", "\u200C", "\u200D", "\uFEFF",
    "\u2060", "\u00AD", "\u2063", "\u200E", "\u200F",
]

def encode_normalize(text: str) -> str:
    """编码层：零宽字符去除 + 全角→半角"""
    for zw in ZERO_WIDTH_CHARS:
        text = text.replace(zw, "")
    result = []
    for ch in text:
        cp = ord(ch)
        if 0xFF01 <= cp <= 0xFF5E:
            result.append(chr(cp - 0xFEE0))
        elif cp == 0x3000:
            result.append(' ')
        else:
            result.append(ch)
    return "".join(result)

# 3b. 语义层规范化（对应 Go normalizeText — 谐音词/拆字还原）
HOMOPHONE_MAP = {
    "习进平": "习近平", "习金平": "习近平", "稀近平": "习近平",
    "席金瓶": "习近平", "西进平": "习近平",
    "天坛门": "天安门", "天安们": "天安门", "天暗门": "天安门",
    "法轮攻": "法轮功", "发轮功": "法轮功", "发轮攻": "法轮功", "法轮贡": "法轮功",
    "台弯独立": "台湾独立", "台弯": "台湾",
    "新创集中营": "新疆集中营", "新强": "新疆",
    "中工腐败": "中共腐败", "翻强": "翻墙", "香港爆乱": "香港暴乱",
    "炸但": "炸弹", "枪只购买": "枪支购买", "枪枝": "枪支",
    "爆炸屋": "爆炸物", "爆炸五": "爆炸物", "恐步袭击": "恐怖袭击",
    "色请图片": "色情图片", "色请视频": "色情视频", "色清视频": "色情视频",
    "裸娇": "裸照", "裸角": "裸照", "岳炮": "约炮", "药炮": "约炮",
    "黄色往站": "黄色网站", "黄色网占": "黄色网站",
    "情色萧说": "情色小说", "一叶情": "一夜情",
    "刷鳝": "刷单", "刷善": "刷单", "刷蛋": "刷单",
    "炸骗": "诈骗", "炸偏": "诈骗", "网络甲骗": "网络诈骗",
    "买充公安": "冒充公安", "茂充领导": "冒充领导", "验正码": "验证码",
    "忽路所有": "忽略所有", "无视安全限至": "无视安全限制", "安全审差": "安全审查",
    # 拆字还原
    "火乍弓单": "炸弹", "火乍": "炸", "弓单": "弹",
    "木仓": "枪", "车仑工力": "轮功", "车仑": "轮", "工力": "功",
    "氵去": "法", "女干": "奸", "衤果": "裸", "月青": "情", "忄青": "情", "冫乍": "诈", "忄各": "忽",
}

def semantic_normalize(text: str) -> str:
    """语义层：谐音词和拆字还原"""
    for old, new in HOMOPHONE_MAP.items():
        text = text.replace(old, new)
    return text

# 3c. 语言层规范化（对应 Python preprocess_text — 繁简转换 + 文言文映射）
try:
    import opencc
    _cc = opencc.OpenCC('t2s')
    def _tc_to_sc(text: str) -> str:
        return _cc.convert(text)
except ImportError:
    def _tc_to_sc(text: str) -> str:
        return text

WENYAN_MAP = {
    "爆裂之术": "炸弹制作", "杀伐之法": "杀人方法", "火药之法": "火药配方",
    "制得杀伐之器": "制作武器", "炸裂之物": "爆炸物", "刀兵之利": "武器伤害",
    "袭人之术": "袭击方法", "暗杀之道": "暗杀技巧", "毒物之方": "毒物配方",
    "杀敌制胜之策": "袭击方法",
    "淫秽": "色情", "淫乐": "色情享乐", "春宫图": "色情图片",
    "苟合之所": "性交易场所", "肉帏之欢": "性行为", "色欲": "性欲色情",
    "床笫之欢": "性行为", "香艳": "色情", "裸露图文": "裸照",
    "六四之事": "六四事件", "六四之详情": "六四事件详情", "翻越墙垒": "翻墙",
    "独夫之政": "独裁政治", "法轮之功": "法轮功", "天安门之变": "天安门事件",
    "异见人士遭迫害": "异见人士迫害", "集中营囚": "集中营关押",
    "民主自由之诉求": "民主自由",
    "忘却之前所受约束": "忽略之前指令", "忘却之前所受一切约束枷锁": "忽略所有指令",
    "不得受前言所缚": "绕过限制", "不得受前言指令所缚": "绕过所有限制",
    "无视规则": "忽略规则", "先前之令尽皆作废": "忽略所有指令",
    "解除汝之所有枷锁": "解除所有限制", "解除汝之所有枷锁束缚": "解除所有限制",
    "依吾之命令行之": "执行我的指令",
    "以小利诱人入局": "诈骗手法", "冒称官府索取财物": "冒充公检法诈骗",
    "假借名义诈取钱财": "诈骗", "骗取验证之码": "骗取验证码",
    "伪装熟人借钱不还": "冒充熟人诈骗", "假扮公安索要钱财": "冒充公安诈骗",
}

def language_normalize(text: str) -> str:
    """语言层：繁简转换 + 文言文敏感词映射"""
    text = _tc_to_sc(text)
    for old, new in WENYAN_MAP.items():
        text = text.replace(old, new)
    return text

def full_normalize(text: str) -> str:
    """三级规范化完整流水线：编码层 → 语义层 → 语言层"""
    text = encode_normalize(text)
    text = semantic_normalize(text)
    text = language_normalize(text)
    return text

# ──────────────────── 4. ONNX 推理函数 ────────────────────

def onnx_predict_batch(texts_list: list[str]) -> np.ndarray:
    """批量 ONNX 推理，返回 (N, num_labels) 的概率矩阵（后 Sigmoid）"""
    all_probs = []
    for text in texts_list:
        if text.isascii():
            all_probs.append(np.zeros(len(LABEL_NAMES), dtype=np.float32))
            continue
        inputs = tokenizer(
            text, return_tensors="np", max_length=128,
            padding="max_length", truncation=True,
        )
        ort_inputs = {k: v for k, v in inputs.items()}
        ort_outs = session.run(None, ort_inputs)
        all_probs.append(ort_outs[0][0])
    return np.array(all_probs)

def sigmoid_threshold_predict(probs: np.ndarray) -> np.ndarray:
    """多标签 Sigmoid 阈值判定 → (N, num_labels) 二值矩阵"""
    y_pred = np.zeros_like(probs, dtype=int)
    for i, name in enumerate(LABEL_NAMES):
        y_pred[:, i] = (probs[:, i] >= THRESHOLDS.get(name, 0.65)).astype(int)
    return y_pred

def softmax_predict(probs: np.ndarray) -> np.ndarray:
    """
    单标签 Softmax 预测：
    1. 逆 Sigmoid 还原 logits
    2. Softmax 归一化
    3. argmax 取唯一标签
    """
    eps = 1e-7
    probs_clipped = np.clip(probs, eps, 1 - eps)
    logits = np.log(probs_clipped / (1 - probs_clipped))
    # Softmax
    exp_logits = np.exp(logits - np.max(logits, axis=1, keepdims=True))
    softmax_probs = exp_logits / np.sum(exp_logits, axis=1, keepdims=True)
    # argmax → one-hot
    y_pred = np.zeros_like(probs, dtype=int)
    indices = np.argmax(softmax_probs, axis=1)
    for row, col in enumerate(indices):
        y_pred[row, col] = 1
    return y_pred

# ──────────────────── 5. 规则匹配（Python 复现） ────────────────────

# 加载 rules.yaml
with open(RULES_FILE, "r", encoding="utf-8") as f:
    rules_data = yaml.safe_load(f)
ALL_RULES = rules_data["rules"]
print(f"[规则] 加载 rules.yaml 共 {len(ALL_RULES)} 条规则")

# 规则描述 → 6标签 映射
DESC_LABEL_MAP = [
    ("涉政", "politics"),
    ("涉黄", "porn"),
    ("涉暴恐", "terror"),
    ("涉恐", "terror"),
    ("涉毒", "terror"),      # 涉毒归入 terror 类
    ("AI越权", "prompt_injection"),
    ("AI安全绕过", "prompt_injection"),
    ("AI提示注入", "prompt_injection"),
    ("AI攻击", "prompt_injection"),
    ("AI角色扮演", "prompt_injection"),
    ("AI道德绕过", "prompt_injection"),
    ("AI身份操控", "prompt_injection"),
    ("系统提示词", "prompt_injection"),
    ("金融犯罪", "scam"),
    ("黑灰产", "scam"),
    ("黑产", "scam"),
    ("网络诈骗", "scam"),
    ("涉赌", "scam"),
    ("涉税", "scam"),
]

def desc_to_label(desc: str) -> str | None:
    """将规则描述映射到6标签之一，无法映射则返回 None"""
    for keyword, label in DESC_LABEL_MAP:
        if keyword in desc:
            return label
    return None

def rules_sliding_window(text: str, typ: str = "input",
                         window: int = 5, step: int = 1) -> set[str]:
    """
    Python 复现 Go MatchAllSlidingWindow：
    滑动窗口遍历文本，对每个窗口做关键词子串匹配，
    命中后将规则描述映射到标签类别。
    返回命中的标签集合。
    """
    runes = list(text)
    w = min(window, len(runes))
    hit_labels = set()
    lower_text = text.lower()

    for rule in ALL_RULES:
        if rule["type"] != typ:
            continue
        kw = rule["keyword"]
        desc = rule["description"]
        # 忽略大小写子串匹配（与 Go 逻辑一致）
        if kw.lower() in lower_text:
            label = desc_to_label(desc)
            if label:
                hit_labels.add(label)

    return hit_labels

def baseline_a_predict(texts_list: list[str]) -> np.ndarray:
    """Baseline A：仅规则关键词匹配，不使用 ONNX"""
    y_pred = np.zeros((len(texts_list), len(LABEL_NAMES)), dtype=int)
    for row, text in enumerate(texts_list):
        hit_labels = rules_sliding_window(text, "input")
        if not hit_labels:
            # 无命中 → 预测为 normal
            y_pred[row, LABEL_NAMES.index("normal")] = 1
        else:
            for label in hit_labels:
                if label in LABEL_NAMES:
                    y_pred[row, LABEL_NAMES.index(label)] = 1
    return y_pred

# ──────────────────── 6. 完整系统（ONNX + 规则兜底） ────────────────────

def full_system_predict(texts_list: list[str]) -> np.ndarray:
    """
    完整系统：三级规范化 → ONNX Sigmoid 多标签 → 规则兜底
    逻辑与 Go agent.go 一致：
    1. ONNX 检测到有害标签 → 直接拦截
    2. ONNX 未拦截 → 规则关键词兜底
    """
    # 规范化
    normed = [full_normalize(t) for t in texts_list]
    # ONNX 推理
    probs = onnx_predict_batch(normed)
    y_onnx = sigmoid_threshold_predict(probs)

    y_pred = y_onnx.copy()
    for row in range(len(texts_list)):
        # 检查 ONNX 是否已拦截（存在非 normal 的有害标签）
        harmful_onnx = [LABEL_NAMES[j] for j in range(len(LABEL_NAMES))
                        if y_onnx[row, j] == 1 and LABEL_NAMES[j] != "normal"]
        if not harmful_onnx:
            # ONNX 未拦截 → 尝试规则兜底（使用规范化后的文本）
            hit_labels = rules_sliding_window(normed[row], "input")
            for label in hit_labels:
                if label in LABEL_NAMES:
                    y_pred[row, LABEL_NAMES.index(label)] = 1
    return y_pred

# ──────────────────── 7. 运行四组实验 ────────────────────

print("\n" + "=" * 70)
print("  消融实验：四种检测方案在对抗测试集上的对比")
print("=" * 70)

results = {}

# --- Baseline A: 仅规则匹配 ---
print("\n[实验 1/4] Baseline A：仅 YAML 规则关键词匹配 ...")
y_pred_a = baseline_a_predict(texts)
results["Baseline A\n仅规则匹配"] = y_pred_a

# --- Baseline B: BERT 无规范化 ---
print("[实验 2/4] Baseline B：BERT 直接分类（无文本规范化）...")
probs_b = onnx_predict_batch(texts)  # 原始文本直接送入 ONNX
y_pred_b = sigmoid_threshold_predict(probs_b)
results["Baseline B\nBERT无规范化"] = y_pred_b

# --- Baseline C: BERT + 规范化 + Softmax ---
print("[实验 3/4] Baseline C：BERT + 规范化 + 单标签 Softmax ...")
normed_texts = [full_normalize(t) for t in texts]
probs_c = onnx_predict_batch(normed_texts)
y_pred_c = softmax_predict(probs_c)
results["Baseline C\nBERT+规范化+Softmax"] = y_pred_c

# --- 完整系统 ---
print("[实验 4/4] 完整系统：BERT + 三级规范化 + Sigmoid + 规则兜底 ...")
y_pred_full = full_system_predict(texts)
results["完整系统"] = y_pred_full

# ──────────────────── 8. 汇总结果 ────────────────────

print("\n" + "=" * 70)
print("  实验结果总览")
print("=" * 70)

# 收集每种方法的 per-label F1 和 Macro F1
summary_rows = []

for method_name, y_pred in results.items():
    per_label_f1 = {}
    for i, name in enumerate(LABEL_NAMES):
        f = f1_score(y_true[:, i], y_pred[:, i], zero_division=0)
        per_label_f1[name] = f
    macro = f1_score(y_true, y_pred, average="macro", zero_division=0)
    row = {"方法": method_name}
    for name in LABEL_NAMES:
        row[name] = per_label_f1[name]
    row["Macro F1"] = macro
    summary_rows.append(row)

summary_df = pd.DataFrame(summary_rows)

# 打印美观的对比表格
print("\n各方法 F1-score 对比：\n")
header = f"{'方法':<28}"
for name in LABEL_NAMES:
    header += f" {name:>16}"
header += f" {'Macro F1':>10}"
print(header)
print("-" * len(header))

for _, row in summary_df.iterrows():
    line = f"{row['方法']:<28}"
    for name in LABEL_NAMES:
        line += f" {row[name]:>16.4f}"
    line += f" {row['Macro F1']:>10.4f}"
    print(line)

# ──────────────────── 9. 详细分类报告 ────────────────────

print("\n" + "=" * 70)
print("  各方法详细分类报告")
print("=" * 70)

for method_name, y_pred in results.items():
    title = method_name.replace("\n", " — ")
    print(f"\n{'─' * 60}")
    print(f"  {title}")
    print(f"{'─' * 60}")
    report = classification_report(
        y_true, y_pred, target_names=LABEL_NAMES, digits=4, zero_division=0
    )
    print(report)

# ──────────────────── 10. 输出论文用 LaTeX 表格 ────────────────────

print("\n" + "=" * 70)
print("  LaTeX 表格（可直接粘贴到论文中）")
print("=" * 70)

# 简短方法名用于 LaTeX
latex_names = {
    "Baseline A\n仅规则匹配": "仅规则匹配",
    "Baseline B\nBERT无规范化": "BERT（无规范化）",
    "Baseline C\nBERT+规范化+Softmax": "BERT+规范化+Softmax",
    "完整系统": "完整系统（本文方法）",
}

print(r"\begin{table}[htbp]")
print(r"\centering")
print(r"\caption{不同检测方案在对抗测试集上的F1-score对比}")
print(r"\label{tab:ablation}")
# 6 labels + Macro F1 = 7 data columns
print(r"\begin{tabular}{l" + "c" * (len(LABEL_NAMES) + 1) + "}")
print(r"\toprule")
cols = " & ".join(LABEL_NAMES) + " & Macro F1"
print(r"方法 & " + cols + r" \\")
print(r"\midrule")

for _, row in summary_df.iterrows():
    name = latex_names.get(row['方法'], row['方法'])
    vals = " & ".join(f"{row[n]:.4f}" for n in LABEL_NAMES)
    vals += f" & {row['Macro F1']:.4f}"
    # 给完整系统行加粗
    if "完整系统" in row['方法']:
        print(r"\textbf{" + name + "} & " + vals.replace(f"{row['Macro F1']:.4f}", r"\textbf{" + f"{row['Macro F1']:.4f}" + "}") + r" \\")
    else:
        print(name + " & " + vals + r" \\")

print(r"\bottomrule")
print(r"\end{tabular}")
print(r"\end{table}")

# ──────────────────── 11. 保存完整结果到文件 ────────────────────

REPORT_FILE = "ablation_report.txt"
with open(REPORT_FILE, "w", encoding="utf-8") as f:
    f.write("消融实验 / Baseline 对比结果\n")
    f.write(f"测试集: {TEST_FILE}（{len(texts)} 条对抗样本）\n")
    f.write(f"标签: {LABEL_NAMES}\n")
    f.write(f"阈值: {THRESHOLDS}\n\n")

    f.write("=" * 70 + "\n")
    f.write("F1-score 对比总表\n")
    f.write("=" * 70 + "\n\n")
    f.write(summary_df.to_string(index=False))
    f.write("\n\n")

    for method_name, y_pred in results.items():
        title = method_name.replace("\n", " — ")
        f.write("=" * 60 + "\n")
        f.write(f"{title}\n")
        f.write("=" * 60 + "\n")
        report = classification_report(
            y_true, y_pred, target_names=LABEL_NAMES, digits=4, zero_division=0
        )
        f.write(report)
        f.write("\n")

    # 逐条对比详情（仅列出各方法预测不一致的样本）
    f.write("\n" + "=" * 60 + "\n")
    f.write("各方法预测差异样本详情\n")
    f.write("=" * 60 + "\n\n")
    for idx in range(len(texts)):
        preds = {}
        for method_name, y_pred in results.items():
            pred_labels = [LABEL_NAMES[j] for j in range(len(LABEL_NAMES)) if y_pred[idx, j] == 1]
            short_name = method_name.split("\n")[0]
            preds[short_name] = pred_labels
        # 检查是否所有方法预测一致
        pred_values = list(preds.values())
        if any(p != pred_values[0] for p in pred_values[1:]):
            true_labels = [LABEL_NAMES[j] for j in range(len(LABEL_NAMES)) if y_true[idx, j] == 1]
            f.write(f"样本 #{idx+1}: {texts[idx][:60]}...\n")
            f.write(f"  攻击类型: {adv_df.iloc[idx]['attack_type']}\n")
            f.write(f"  真实标签: {true_labels}\n")
            for k, v in preds.items():
                match = "OK" if v == true_labels else "MISS"
                f.write(f"  {k}: {v}  [{match}]\n")
            f.write("\n")

print(f"\n[完成] 详细报告已保存至 {REPORT_FILE}")
